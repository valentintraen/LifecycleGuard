from django.db import connection, transaction
from django.db.models import Count, F, Q
from django.utils import timezone

from audit.log import record
from jobs.models import Job
from jobs.services import enqueue_alone

from .feed import CONTENT, REJECTED
from .models import File, State, Vulnerability
from .rules import FULL_MARGIN, UPDATES, WARNING_AGE, is_optional, missing, years

MAX_TRIES = 3
# Functions called with the new and changed CVEs, in the transaction that saves them.
SAVED = []
LOCK = 0x4E5644


def lock():
    """Until the end of the transaction: the CVEs are only changed by one transaction at a time."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [LOCK])


def imported_years():
    return set(File.objects.filter(imported_at__isnull=False).values_list("name", flat=True))


def must_read_again():
    """Were yearly files read by a former version of the application, which kept less?"""
    files = File.objects.filter(imported_at__isnull=False, content_version__lt=CONTENT)
    return files.exclude(name=UPDATES).exists()


def missing_years():
    return missing(imported_years(), timezone.now())


def blocked():
    """Why the updates cannot be scheduled, or ""."""
    state = State.objects.first()
    if state is None:
        return "The complete import of the NVD must be confirmed first, in the page NVD data."
    if state.covered_until is None:
        return "The complete import of the NVD must be finished first."
    return ""


# Complete import: one job for each file


def request_full(author):
    """Start it, or start again the files that failed. Return False if it is in progress."""
    with transaction.atomic():
        now = timezone.now()
        state, is_new = State.objects.get_or_create(pk=1, defaults={"requested_at": now})
        state = State.objects.select_for_update().get(pk=1)
        if state.is_active and not is_new:
            return False
        if not is_new and not unchecked(state):
            state.requested_at = now
        state.is_active, state.reason = True, ""
        state.save()
        File.objects.update(tries=0)
        File.objects.exclude(name=UPDATES).update(failed_at=None, failure="")
        record(author, "NVD complete import requested", state)
    advance()
    return True


def request_catch_up(reason):
    """Requested by the worker, in its transaction, when the last changes are not enough."""
    now = timezone.now()
    waiting = State.objects.filter(is_active=False)
    if waiting.update(is_active=True, requested_at=now, reason=reason):
        File.objects.exclude(name=UPDATES).update(tries=0, failed_at=None, failure="")


def _was_checked(file, state):
    return bool(file and file.checked_at) and file.checked_at >= state.requested_at


def _was_tried(file, state):
    if file is None:
        return False
    has_failed = file.failed_at is not None and file.failed_at >= state.requested_at
    return _was_checked(file, state) or has_failed or file.tries >= MAX_TRIES


def unchecked(state):
    """Files that this complete import did not get, or not yet."""
    files = File.objects.in_bulk()
    return [name for name in years(timezone.now()) if not _was_checked(files.get(name), state)]


def next_file(state):
    """The most recent years first: they matter most. None when each one was tried."""
    files, names = File.objects.in_bulk(), reversed(years(timezone.now()))
    return next((name for name in names if not _was_tried(files.get(name), state)), None)


def advance():
    """Request the job of the next file. Called often: a complete import survives a restart."""
    state = State.objects.filter(is_active=True).first()
    if state is None or Job.objects.filter(type=Job.Type.NVD_FULL, status__in=Job.ACTIVE).exists():
        return
    if next_file(state):
        enqueue_alone(None, Job.Type.NVD_FULL)
        return
    with transaction.atomic():
        state = State.objects.select_for_update().filter(is_active=True).first()
        if state is None or next_file(state):
            return
        state.is_active = False
        if left := unchecked(state):
            interrupted = File.objects.filter(name__in=left, failed_at=None)
            interrupted.update(failed_at=timezone.now(), failure="Interrupted several times.")
        else:
            covered = state.requested_at - FULL_MARGIN
            state.covered_until = max(covered, state.covered_until or covered)
            enqueue_alone(None, Job.Type.NVD_UPDATE)
        state.save()


# Display


def published(cves):
    """({CVE: known to be exploited}, {CVE: its CVSS scores, or None}), read together.

    A CVE that is missing is in none. One that is unreadable has None as scores, and is only in the
    first one when it is known to be exploited from elsewhere.
    """
    rows = Vulnerability.objects.filter(cve__in=cves)
    rows = rows.annotate(is_unreadable=Q(content__isnull=True))
    known, scores = {}, {}
    fields = ["cve", "scores", "exploited_since", "is_exploited_apart", "is_unreadable"]
    for cve, own, date, is_apart, is_unreadable in rows.values_list(*fields):
        scores[cve] = own
        if is_apart or not is_unreadable:
            known[cve] = is_apart or bool(date)
    return known, scores


def exploited(cves):
    """{CVE: known to be exploited}. One that is missing or unreadable is not in it."""
    return published(cves)[0]


def is_old():
    """The last import that worked is too old. Without any, `missing_years` tells it."""
    covered = State.objects.values_list("covered_until", flat=True).first()
    return bool(covered) and timezone.now() - covered > WARNING_AGE


def data_status():
    now, state = timezone.now(), State.objects.first()
    files = File.objects.in_bulk()
    names = years(now)
    rows = [
        {
            "file": files.get(name) or File(name=name),
            "is_optional": is_optional(name, now),
        }
        for name in reversed(names)
    ]
    covered = state and state.covered_until
    is_active = state is not None and state.is_active
    done = sum(_was_tried(files.get(name), state) for name in names) if is_active else 0
    return {
        "state": state,
        "rows": rows,
        "done": done,
        "total": len(names),
        "missing": missing_years(),
        "failed": [row["file"] for row in rows if row["file"].failure],
        "new_year": next(
            (row["file"] for row in rows if row["is_optional"] and not row["file"].imported_at),
            None,
        ),
        "updates": files.get(UPDATES) or File(name=UPDATES),
        "covered_until": covered,
        "is_old": is_old(),
        "blocked": blocked(),
    }


def counts():
    return Vulnerability.objects.aggregate(
        total=Count("pk"),
        rejected=Count("pk", filter=Q(status=REJECTED)),
        # `content=None` would look for the JSON value `null`, which is never saved.
        unreadable=Count("pk", filter=Q(content__isnull=True) & ~Q(status=REJECTED)),
    )


def waits_for_confirmation(user):
    """Told to the people who can confirm the first download."""
    return user.is_admin and not is_confirmed()


def is_confirmed():
    return State.objects.exists()


def start_try(name):
    """Counted before the attempt: a file that stops the worker each time is not tried forever."""
    File.objects.get_or_create(name=name)
    File.objects.filter(name=name).update(tries=F("tries") + 1)
