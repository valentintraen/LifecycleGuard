"""What the pages and the notifications say of the backups. The files are read by `dumper`."""

import math
import shlex
import tomllib
from functools import lru_cache

from django.conf import settings
from django.db.models import Count, Q
from django.utils import timezone

from audit.models import AuditEntry
from jobs.models import Job, Schedule

from .models import Backup, BackupSettings
from .releases import key
from .rules import BAD, WARNING, backup_level, backup_name

NOT_SET = "Choose the folder of the backups on the machine first: see docs/backup.md."
SCRIPT_KEPT = 50


@lru_cache
def version():
    """The installed one, such as 1.0.0rc2."""
    with (settings.BASE_DIR / "pyproject.toml").open("rb") as file:
        return tomllib.load(file)["project"]["version"]


def backup_settings():
    return BackupSettings.objects.first() or BackupSettings()


def blocked():
    """Why the application cannot make a backup, or ""."""
    return "" if settings.BACKUP_DIR else NOT_SET


def record_backup(name, size, is_default_folder=False):
    """Made by deploy/backup.sh, that `web` cannot look at."""
    place = Backup.Place.DEFAULT if is_default_folder else Backup.Place.UNKNOWN
    Backup.objects.create(
        name=backup_name(name), size=size, made_at=timezone.now(), version=version(), place=place
    )
    unseen = Backup.objects.filter(origin=Backup.Origin.SCRIPT).exclude(place=Backup.Place.ROOT)
    old = list(unseen.values_list("pk", flat=True)[SCRIPT_KEPT:])
    Backup.objects.filter(pk__in=old).delete()


def last_backup():
    """The last one that succeeded, unless its file was deleted since."""
    good = Backup.objects.filter(status=Backup.Status.GOOD)
    return good.exclude(is_present=False).first()


def is_scheduled():
    return _schedule() is not None


def _schedule():
    return Schedule.objects.filter(type=Job.Type.BACKUP, is_enabled=True).first()


def _days(stored, schedule):
    """After how many days a backup is too old. Without a warning, two runs that were missed."""
    return stored.days or (math.ceil(schedule.hours * 2 / 24) if schedule else 0)


def failure(last=None):
    """(date, message) of what does not work since the last backup, or None."""
    last = last or last_backup()
    # The clock was wrong: the order of the rows is still the right one.
    wrong_clock = last is not None and last.made_at > timezone.now()
    failed = Backup.objects.filter(status=Backup.Status.FAILED).first()
    if failed and (
        last is None or failed.made_at > last.made_at or (wrong_clock and failed.pk > last.pk)
    ):
        return failed.made_at, failed.failure
    job = Job.objects.filter(type=Job.Type.BACKUP).exclude(finished_at=None).first()
    lost = job and job.status in (Job.Status.FAILED, Job.Status.INTERRUPTED)
    # Stopped just after the end of the file.
    lost = lost and not Backup.objects.filter(job=job, status=Backup.Status.GOOD).exists()
    if lost and (last is None or wrong_clock or job.finished_at > last.made_at):
        return job.finished_at, job.message
    return None


def folder_problem(stored=None, schedule=None):
    """(date, message) of a folder that cannot be used now, or None: the next backup would fail."""
    stored = stored or backup_settings()
    if schedule and not settings.BACKUP_DIR:
        return timezone.now(), NOT_SET
    if settings.BACKUP_DIR and stored.problem:
        return stored.checked_at, stored.problem
    return None


class State:
    """Read once for each page: the home page of the admins shows it too."""

    def __init__(self):
        self.last, stored = last_backup(), backup_settings()
        schedule = _schedule()
        self.failure, self.problem = failure(self.last), folder_problem(stored, schedule)
        self.is_watched = bool(stored.days or schedule)
        self.level, self.label = backup_level(
            self.last and self.last.made_at,
            _days(stored, schedule),
            timezone.now(),
            bool(self.failure),
        )
        if self.problem and not self.failure and self.level != BAD:
            self.level, self.label = WARNING, "Folder cannot be used"


def state():
    """(level, label, last backup, failure or problem of the folder)."""
    now = State()
    return now.level, now.label, now.last, now.failure or now.problem


def warnings():
    """[(text, page)] for the home page of the admins."""
    now, page = State(), "backup_list"
    if now.failure:
        return [("The last backup failed.", page)]
    if now.problem:
        return [(now.problem[1], page)]
    if not now.is_watched:
        return []
    if now.last is None:
        return [("No backup is known.", page)]
    if now.level == BAD:
        return [(f"The last known backup is of {now.last.made_at:%Y-%m-%d}.", page)]
    return []


def news():
    """[(key, text)] for the notifications: what a person has to look at."""
    now = State()
    since = now.last.made_at.isoformat() if now.last else "never"
    if now.failure:
        date, message = now.failure
        # Once until the next success, whatever the number of tries.
        return [(f"failed:{since}", f"Backup failed on {date:%Y-%m-%d}: {message}")]
    if now.problem:
        return [(f"folder:{since}", now.problem[1])]
    if now.level in (BAD, WARNING) and now.last:
        return [(f"old:{since}", f"Last backup of {now.last.made_at:%Y-%m-%d}")]
    return []


UNKNOWN_FOLDER = "FOLDER"  # chosen on the machine: the page says to replace it


def command(backup):
    """What to type on the machine, or "" when the file cannot be restored as it is."""
    if backup.status not in (Backup.Status.GOOD, Backup.Status.FOUND) or backup.is_present is False:
        return ""
    if is_newer(backup):
        return ""
    if backup.place == Backup.Place.ROOT and settings.BACKUP_DIR:
        path = "/".join(filter(None, [settings.BACKUP_DIR.rstrip("/"), backup.folder, backup.name]))
    elif backup.place == Backup.Place.DEFAULT:
        path = f"backups/{backup.name}"
    else:
        return f"deploy/restore.sh {UNKNOWN_FOLDER}/{backup.name}"
    return f"deploy/restore.sh {shlex.quote(path)}"


def is_newer(backup):
    """Made by a more recent version than this one. deploy/restore.sh checks the file itself."""
    made_with, installed = key(backup.version), key(version())
    return bool(made_with and installed and made_with > installed)


def add_losses(backups):
    """What was saved since each one: what a restore would take away."""
    backups = list(backups)
    changes = {f"b{row.pk}": Count("pk", filter=Q(created_at__gt=row.made_at)) for row in backups}
    collections = {
        f"b{row.pk}": Count("pk", filter=Q(finished_at__gt=row.made_at)) for row in backups
    }
    done = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE)
    if backups:
        changes = AuditEntry.objects.aggregate(**changes)
        collections = done.aggregate(**collections)
    for row in backups:
        row.command, row.is_newer = command(row), is_newer(row)
        row.has_unknown_folder = f" {UNKNOWN_FOLDER}/" in row.command
        row.lost_changes = changes[f"b{row.pk}"]
        row.lost_collections = collections[f"b{row.pk}"]
    return backups
