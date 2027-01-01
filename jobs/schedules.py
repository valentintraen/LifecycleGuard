"""Jobs requested by the worker at a chosen frequency, and at a chosen time.

An application registers its tasks in TASKS. Nothing is enabled by default.
"""

import logging
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from .models import Job, Schedule
from .services import enqueue_alone
from .times import first_run, following_run

logger = logging.getLogger(__name__)

FREQUENCIES = {
    2: "Every 2 hours",
    6: "Every 6 hours",
    12: "Every 12 hours",
    24: "Every day",
    48: "Every 2 days",
    168: "Every week",
}


@dataclass(frozen=True)
class Task:
    contacts: str  # host names, displayed
    minimum: int  # hours
    default: int
    # Why it cannot run yet, or "".
    blocked: Callable[[], str] = lambda: ""
    maximum: int = 168
    # For a job of each server: servers(schedule) and request(author, servers), which returns the
    # number of jobs created. Without them, the task is a single job.
    servers: Callable | None = None
    request: Callable | None = None

    def choices(self):
        return [
            (hours, label)
            for hours, label in FREQUENCIES.items()
            if self.minimum <= hours <= self.maximum
        ]


TASKS = {}  # {Job.Type: Task}


def get(type_):
    defaults = {"hours": TASKS[type_].default}
    return Schedule.objects.get_or_create(type=type_, defaults=defaults)[0]


def next_run(schedule, is_new, now):
    """After a change made by a person."""
    if not schedule.is_enabled:
        return None
    if not is_new and schedule.next_run_at and schedule.next_run_at <= now:
        return schedule.next_run_at  # missed while the worker was stopped: still to do
    if schedule.at:
        return first_run(now, schedule.at, schedule.time_zone)
    if is_new or schedule.next_run_at is None:
        return now
    return min(schedule.next_run_at, now + timedelta(hours=schedule.hours))


def after_run(schedule, now):
    if schedule.at:
        days = schedule.hours // 24
        return following_run(schedule.next_run_at, now, days, schedule.at, schedule.time_zone)
    return now + timedelta(hours=schedule.hours)


def request(author, schedule):
    """Return the number of jobs created. One that is already queued or running counts as done."""
    task = TASKS[schedule.type]
    if task.request:
        return task.request(author, task.servers(schedule))
    return int(enqueue_alone(author, schedule.type))


def run_due():
    """Request the jobs whose time has come. Whatever was missed during a stop is run once."""
    now = timezone.now()
    due = Schedule.objects.filter(is_enabled=True, next_run_at__lte=now, type__in=TASKS)
    for pk in list(due.values_list("pk", flat=True)):
        try:
            _run(due, pk, now)
        except Exception:  # the others are requested, and this one is tried again
            logger.exception("The schedule %s failed", pk)


@transaction.atomic
def _run(due, pk, now):
    schedule = due.select_for_update(skip_locked=True).filter(pk=pk).first()
    if schedule is None:  # another thread, or a change made meanwhile
        return
    request(None, schedule)
    schedule.next_run_at = after_run(schedule, now)
    schedule.save(update_fields=["next_run_at"])


def limited_to(tag):
    """Names of the schedules that a tag limits."""
    return [
        f"Schedule {schedule}" for schedule in Schedule.objects.filter(is_limited=True, tags=tag)
    ]


def _last_results(type_, servers):
    """[(status, number)] of the last job of each server: one alone says nothing of the others."""
    jobs = Job.objects.filter(type=type_, server__in=servers).order_by("server_id", "-pk")
    found = Counter(jobs.distinct("server_id").values_list("status", flat=True))
    result = [(label, found[status]) for status, label in Job.Status.choices if found[status]]
    never = len(servers) - found.total()
    return result + ([("Never collected", never)] if never else [])


def rows():
    known = Schedule.objects.in_bulk()
    result = []
    for type_, task in TASKS.items():
        schedule = known.get(type_) or Schedule(type=type_, hours=task.default)
        servers = task.servers(schedule) if task.servers else None
        result.append(
            {
                "schedule": schedule,
                "task": task,
                "frequency": FREQUENCIES.get(schedule.hours, f"Every {schedule.hours} hours"),
                "blocked": task.blocked(),
                "servers": None if servers is None else len(servers),
                "tags": schedule.tags.all() if schedule.is_limited else [],
                "results": _last_results(type_, servers) if servers else [],
                "last": Job.objects.filter(type=type_).first(),
            }
        )
    return result
