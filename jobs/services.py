"""Job queue, stored in the Job table.

An application registers in HANDLERS the function that runs its type of job. It receives the job,
and returns its status, then optionally a message and what could not be determined.
"""

import logging
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from audit.log import record, user_of
from inventory.models import Server, in_service

from .models import Heartbeat, Job

logger = logging.getLogger(__name__)

HANDLERS = {}
# Functions called once when the worker starts, beside the jobs.
AT_START = []
# Functions called by the worker every 15 seconds, and after each job. A collection or a discovery
# does not call them.
OFTEN = []
# Longer than any job: one that is still running after it has lost its worker.
MAX_DURATION = timedelta(minutes=5)
HEARTBEAT_MAX_AGE = timedelta(seconds=60)


class Interrupted(Exception):
    """The job was marked as interrupted: its result must not be saved."""


@transaction.atomic
def enqueue(author, type_, servers, restarted=None):
    """Return the number of jobs created: a server already queued or running gets no other one.

    One audit entry per request, whatever the number of servers. `restarted` is a former job.
    Without author, the worker requested it: only the actions of the users are in the audit log.
    """
    # Locked, so that a simultaneous request waits and the entry names the right servers.
    locked = Server.objects.select_for_update(no_key=True).order_by("pk")
    # One that was decommissioned meanwhile is not contacted.
    servers = list(in_service(locked).filter(pk__in=[server.pk for server in servers]))
    active = Job.objects.filter(type=type_, status__in=Job.ACTIVE, server__in=servers)
    busy = set(active.values_list("server_id", flat=True))
    user = user_of(author)
    name = author.get_username() if author and not user else ""
    created = [
        Job(type=type_, server=server, requested_by=user, requested_with=name)
        for server in servers
        if server.pk not in busy
    ]
    if not created:
        return 0
    Job.objects.bulk_create(created, ignore_conflicts=True)
    label = Job.Type(type_).label.lower()
    if author is None:
        return len(created)
    if restarted:
        record(author, "job restarted", created[0].server, {"job": restarted.pk})
    elif len(created) == 1:
        record(author, f"{label} requested", created[0].server)
    else:
        details = {"servers": ", ".join(sorted(job.server.name for job in created))}
        name = f"{label} of {len(created)} servers"
        record(author, f"{label} requested", created[0], details, name=name)
    return len(created)


def enqueue_alone(author, type_, restarted=None):
    """Request a job that concerns no server. Return False if one is already queued or running.

    Without author, the worker requested it: only the actions of the users are in the audit log.
    """
    try:
        with transaction.atomic():
            job = Job.objects.create(type=type_, requested_by=author)
            if restarted:
                record(author, "job restarted", job, {"job": restarted.pk})
            elif author:
                record(author, f"{job.get_type_display()} requested", job)
    except IntegrityError:  # the constraint of the table keeps only one active job
        return False
    return True


def claim():
    """Take the oldest queued job, or None. Two workers never take the same one."""
    with transaction.atomic():
        queued = Job.objects.filter(status=Job.Status.QUEUED, type__in=HANDLERS)
        job = queued.select_for_update(skip_locked=True).order_by("pk").first()
        if job:
            job.status, job.started_at = Job.Status.RUNNING, timezone.now()
            job.save(update_fields=["status", "started_at"])
        return job


def ensure_running(job):
    """Call it in the transaction that saves the result."""
    if not Job.objects.select_for_update().filter(pk=job.pk, status=Job.Status.RUNNING).exists():
        raise Interrupted


def finish(job, status, message="", unknown=()):
    """Write the result, unless the job was marked as interrupted meanwhile."""
    running = Job.objects.filter(pk=job.pk, status=Job.Status.RUNNING)
    running.update(
        status=status, message=message, unknown=list(unknown), finished_at=timezone.now()
    )


def run_next():
    """Run one job. Return False if the queue is empty."""
    job = claim()
    if job is None:
        return False
    try:
        finish(job, *HANDLERS[job.type](job))
    except Interrupted:
        logger.warning("Job %s lasted too long: its result was dropped", job.pk)
    except Exception as error:
        # The details may contain text from a server: they stay out of the interface.
        logger.exception("Job %s failed", job.pk)
        is_full = getattr(error.__cause__, "sqlstate", "") == "53100"  # disk_full
        reason = "Internal error: see the log of the worker."
        reason = "The disk of the database is full." if is_full else reason
        finish(job, Job.Status.FAILED, reason)
    # An import has several steps, that go on at once. Collections come by hundreds: what follows
    # them is done together, by the call of every 15 seconds.
    if job.type not in Job.BY_SERVER:
        call_all(OFTEN)
    return True


def call_all(actions):
    """One that fails does not stop the others."""
    for action in actions:
        try:
            action()
        except Exception:
            logger.exception("%s failed: it will be called again", action.__name__)


def mark_interrupted():
    now = timezone.now()
    lost = Job.objects.filter(status=Job.Status.RUNNING, started_at__lt=now - MAX_DURATION)
    return lost.update(
        status=Job.Status.INTERRUPTED,
        finished_at=now,
        message="The worker stopped before the end. Restart this job.",
    )


def beat():
    Heartbeat.objects.update_or_create(pk=1, defaults={"seen_at": timezone.now()})


def worker_is_alive():
    return Heartbeat.objects.filter(seen_at__gt=timezone.now() - HEARTBEAT_MAX_AGE).exists()
