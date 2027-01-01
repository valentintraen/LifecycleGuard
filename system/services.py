from django.db.models import Min
from django.utils import timezone

from dashboards.services import select_servers
from inventory.models import Server, in_service
from jobs.models import Heartbeat, Job, Schedule
from jobs.services import worker_is_alive
from lifecycle import services as lifecycle
from nvd import services as nvd
from scores import services as scores
from vulns import services as vulns

from . import backups
from .backups import version
from .models import Updates
from .releases import newer
from .rules import (
    BAD,
    GOOD,
    UNKNOWN,
    WARNING,
    Row,
    age_check,
    collection_level,
    data_level,
    import_check,
    queue_level,
    update_level,
    worker_check,
    worst,
)

# What cannot succeed without a person, or a new try.
FAILURES = (Job.Status.FAILED, Job.Status.INTERRUPTED)


def state():
    """The rows of the page, by category."""
    return [
        ("Application", [version_row(), _worker(), _queue(), _backup()]),
        ("Collections", [_collections()]),
        ("Public data", _public_data()),
    ]


def _public_data():
    return [_eol(), _nvd(), _epss(), *_distributions()]


def checks():
    """The same rows as the page, for a supervision tool: no name, date or detail (OPS-5)."""
    data = _public_data()
    found = {
        "worker": worker_check(_worker()),
        "imports": worst(map(import_check, data)),
        "data": worst(map(age_check, data)),
    }
    if backups.is_scheduled():  # another tool may make them
        found["backups"] = worker_check(_backup())
    return found


def updates():
    return Updates.objects.first() or Updates()


def new_version():
    return newer(updates().versions, version())


def version_row():
    stored, found = updates(), new_version()
    stopped = _stopped(stored.checked_at, Job.Type.VERSIONS)
    failed_at = stored.failed_at or (stopped and stopped[0])
    level, label = update_level(stored.checked_at, failed_at, found, timezone.now())
    details = [f"Installed: {version()}."]
    if found:
        details.append(f"{found} is available. It is installed on the host, with deploy/update.sh.")
    if found is None:
        details.append("The installed version is not understood.")
    if failure := stored.failure or (stopped and stopped[1]):
        details.append(failure)
    if not Schedule.objects.filter(type=Job.Type.VERSIONS, is_enabled=True).exists():
        details.append("The daily check is disabled in the schedules.")
    return Row("Version", level, label, stored.checked_at, failed_at, details, "update_state")


def _worker():
    seen_at = Heartbeat.objects.values_list("seen_at", flat=True).first()
    if worker_is_alive():
        level, label = GOOD, "Works"
    elif seen_at:
        level, label = BAD, "Does not answer"
    else:
        level, label = UNKNOWN, "Never seen"
    return Row("Worker", level, label, seen_at)


def _queue():
    queued = Job.objects.filter(status=Job.Status.QUEUED)
    number, oldest = queued.count(), queued.aggregate(oldest=Min("created_at"))["oldest"]
    running = Job.objects.filter(status=Job.Status.RUNNING).count()
    details = [f"Queued: {number}. Running: {running}."]
    if oldest:
        details.append(f"The oldest one waits since {oldest:%Y-%m-%d %H:%M} UTC.")
    level, label = queue_level(worker_is_alive(), oldest, timezone.now())
    failed_at = _last(FAILURES)
    return Row("Job queue", level, label, _last([Job.Status.DONE]), failed_at, details, "job_list")


def _last(statuses, **filters):
    jobs = Job.objects.filter(status__in=statuses, **filters).exclude(finished_at=None)
    return jobs.order_by("-finished_at").values_list("finished_at", flat=True).first()


def _backup():
    level, label, last, failed = backups.state()
    details = [f"{last.name}, {_size(last.size)}"] if last else []
    if failed and failed[1]:
        details.append(failed[1])
    made_at, failed_at = last and last.made_at, failed and failed[0]
    return Row("Last backup", level, label, made_at, failed_at, details, "backup_list")


def _size(size):
    return f"{size / 1024**2:.1f} MB"


def _collections():
    collections = {"type": Job.Type.COLLECT}
    succeeded_at = _last([Job.Status.DONE], **collections)
    failed_at = _last(FAILURES, **collections)
    late, number = len(select_servers("", True)), in_service(Server.objects).count()
    active = in_service(Server.objects).filter(is_suspended=False)
    jobs = Job.objects.filter(**collections, server__in=active).exclude(finished_at=None)
    last = jobs.order_by("server_id", "-finished_at", "-pk").distinct("server_id")
    failed = sum(status in FAILURES for status in last.values_list("status", flat=True))
    details = [f"Servers not collected for more than 3 days: {late}."] if late else []
    if failed:
        details.append(f"Servers whose last collection failed: {failed}.")
    level, label = collection_level(succeeded_at, failed, late, number, active.count())
    return Row("Servers", level, label, succeeded_at, failed_at, details, "job_list")


def _stopped(succeeded_at, *types):
    """(date, message) of the last import, when it failed since this success.

    Its own table only has the failures that were expected: not a worker that stops, for example.
    """
    jobs = Job.objects.filter(type__in=types).exclude(finished_at=None)
    last = jobs.order_by("-finished_at").first()
    if last is None or last.status not in FAILURES:
        return None
    if succeeded_at and succeeded_at >= last.started_at:
        return None  # this part of the import succeeded
    return last.finished_at, last.message


def _import(name, succeeded_at, failures, is_old, dated_at, page, others=()):
    """`failures`: [(date, message)], empty items included."""
    failures = [row for row in failures if row and row[0]]
    failed_at = max((date for date, _ in failures), default=None)
    level, label = data_level(succeeded_at, failed_at, is_old)
    details = [f"Last data: {dated_at:%Y-%m-%d}."] if dated_at else []
    details += [*dict.fromkeys(message for _, message in failures if message), *others]
    if others and level == GOOD:
        level, label = WARNING, "Not complete"
    return Row(name, level, label, succeeded_at, failed_at, details, page, bool(others))


def _eol():
    data, page = lifecycle.data_status(), "eol_list"
    failure = data["failure"]
    failures = [failure and (failure.finished_at, failure.message)]
    dates = data["is_stale"], data["dated_at"]
    imports = Job.objects.filter(type=Job.Type.EOL_IMPORT, status=Job.Status.DONE)
    unread = imports.order_by("-finished_at").values_list("unknown", flat=True).first()
    others = [f"Products not updated: {len(unread)}."] if unread else []
    return _import("End of life", data["succeeded_at"], failures, *dates, page, others)


def _nvd():
    data = nvd.data_status()
    updates, covered = data["updates"], data["covered_until"]
    succeeded_at = covered and (updates.checked_at or covered)
    failures = [
        *((file.failed_at, f"File {file.name}: {file.failure}") for file in data["failed"]),
        (updates.failed_at, updates.failure),
        _stopped(succeeded_at, Job.Type.NVD_UPDATE),
        _stopped(None, Job.Type.NVD_FULL),
    ]
    others = []
    if data["missing"]:
        others = [f"Years missing from the data: {', '.join(map(str, data['missing']))}."]
    if data["failed"]:
        others.append("A yearly file failed: its CVEs may be missing or old.")
    return _import("NVD", succeeded_at, failures, data["is_old"], covered, "nvd_data", others)


def _epss():
    data = scores.data_status()
    return _file("EPSS", data["file"], data["is_old"], "score_data", Job.Type.EPSS_IMPORT)


def _distributions():
    return [
        _file(row["database"].label, row["source"], row["is_old"], "cve_data", Job.Type.CVE_IMPORT)
        for row in vulns.data_status()
    ]


def _file(name, file, is_old, page, job_type):
    """`file`: a row with `imported_at`, `published_at`, `failed_at` and `failure`."""
    succeeded_at = file and file.imported_at
    failures = [file and (file.failed_at, file.failure), _stopped(succeeded_at, job_type)]
    return _import(name, succeeded_at, failures, is_old, file and file.published_at, page)


def warnings(user):
    """[(text, page)] for the home page."""
    if not user.is_admin:
        return []
    return [*_update_warnings(), *backups.warnings()]


def _update_warnings():
    if found := new_version():
        return [(f"Version {found} of LifecycleGuard is available.", "update_state")]
    return []
