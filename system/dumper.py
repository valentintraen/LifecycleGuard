"""Makes a backup in the folder mounted by the administrator. Only the worker runs it (OPS-6).

A file gets its name once it was read again completely: before that, it ends with .partial.
"""

import logging
import os
import subprocess
from datetime import UTC, datetime, timedelta
from time import monotonic

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from audit.log import record
from jobs.models import Job
from jobs.services import ensure_running

from .backups import backup_settings, blocked, version
from .folders import FILE, Folder, FolderError, explain
from .models import Backup

logger = logging.getLogger(__name__)
ROLE = "lifecycleguard_backup"  # reads everything and writes nothing: see system.database
SECONDS = 240  # the whole job must end before jobs.services.MAX_DURATION
CHECK_EVERY = timedelta(minutes=10)
MISSING_KEPT = timedelta(days=30)
FAILURES_KEPT = 20
STOPPED = "The worker stopped before the end."
_Status, _Origin, _Place = Backup.Status, Backup.Origin, Backup.Place


class BackupError(Exception):
    """The message can be displayed."""


def run(job):
    """Run by the worker: return the status of the job and a message."""
    if reason := blocked():
        return Job.Status.FAILED, reason
    chosen, now = backup_settings(), timezone.now()
    backup = Backup.objects.create(
        name=f"lifecycleguard-{now:%Y%m%d-%H%M%S}.dump",
        made_at=now,
        version=version(),
        status=_Status.RUNNING,
        origin=_Origin.JOB,
        place=_Place.ROOT,
        folder=chosen.folder,
        job=job,
    )
    try:
        with Folder(chosen.folder, create=True) as folder:
            size = _make(job, folder, backup.name)
    except (BackupError, FolderError) as error:
        return _failed(backup, str(error))
    except OSError as error:
        return _failed(backup, explain(error))
    except BaseException:
        _failed(backup, "Internal error: see the log of the worker.")
        raise
    _succeeded(backup, size)
    deleted = _rotate(chosen.keep, backup)
    check_folder_now()
    message = f"{backup.name}, {size / 1024**2:.1f} MB."
    if deleted:
        message = f"{backup.name}, {size / 1024**2:.1f} MB. Older ones deleted: {deleted}."
    return Job.Status.DONE, message


def _failed(backup, message):
    Backup.objects.filter(pk=backup.pk).update(status=_Status.FAILED, failure=message[:300])
    old = Backup.objects.filter(status=_Status.FAILED).values_list("pk", flat=True)
    Backup.objects.filter(pk__in=list(old[FAILURES_KEPT:])).delete()
    return Job.Status.FAILED, message


def _succeeded(backup, size):
    values = {"status": _Status.GOOD, "size": size, "is_present": True, "failure": ""}
    Backup.objects.filter(pk=backup.pk).update(**values)


def _make(job, folder, name):
    with connection.cursor() as cursor:  # deploy/backup.sh, on the same database
        cursor.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE application_name = 'pg_dump' AND datname = current_database()"
        )
        if cursor.fetchone()[0]:
            raise BackupError("Another backup is running: try again later.")
    partial, end = f"{name}.partial", monotonic() + SECONDS
    file = folder.new(partial)
    try:
        # The application has no large object. One that this account cannot read would stop it.
        options = ["--format=custom", "--no-acl", "--no-large-objects", "--no-password"]
        _program("pg_dump", options, end, stdout=file)
        os.fsync(file)
        # A full disk or an interruption can leave a file that cannot be restored.
        os.lseek(file, 0, os.SEEK_SET)
        tables = _program("pg_restore", ["--list"], end, stdin=file, stdout=subprocess.PIPE)
        if b" TABLE DATA public inventory_server " not in tables:
            raise BackupError("The file is not complete: it was deleted.")
        os.lseek(file, 0, os.SEEK_SET)
        _program("pg_restore", ["--file=/dev/null"], end, stdin=file)
        size = os.fstat(file).st_size
        with transaction.atomic():
            ensure_running(job)
            folder.rename(partial, name)
    except BaseException:
        folder.delete(partial)
        raise
    finally:
        os.close(file)
    return size


def _program(name, arguments, end, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL):
    database = settings.DATABASES["default"]
    environment = {
        "LC_ALL": "C",
        "PGHOST": database["HOST"],
        "PGPORT": str(database["PORT"]),
        "PGDATABASE": database["NAME"],
        "PGUSER": ROLE,
        "PGPASSWORD": settings.BACKUP_DB_PASSWORD,
        "PGCONNECT_TIMEOUT": "10",
    }
    if name != "pg_dump":  # it only reads the file
        environment = {"LC_ALL": "C"}
    try:
        done = subprocess.run(  # noqa: S603 - fixed programs and arguments, without a shell
            [f"{settings.POSTGRES_PROGRAMS}/{name}", *arguments],
            stdin=stdin,
            stdout=stdout,
            stderr=subprocess.PIPE,
            env=environment,
            timeout=max(1, end - monotonic()),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise BackupError("The backup lasted too long: use deploy/backup.sh.") from None
    except FileNotFoundError:
        raise BackupError(f"The program {name} is not in this image.") from None
    if done.returncode:
        text = done.stderr[-2000:].decode(errors="replace")
        logger.error("%s failed: %s", name, text)
        if "No space left" in text or "quota exceeded" in text:
            raise BackupError("The disk of the backups is full.")
        if "authentication failed" in text or "not permitted to log in" in text:
            raise BackupError("PostgreSQL refuses the account of the backups: see docs/backup.md.")
        raise BackupError(f"{name} failed: see the log of the worker.")
    return done.stdout


def _rotate(keep, made):
    """Deletes the older ones of this job. The new one is kept, whatever the clock."""
    own = Backup.objects.filter(status=_Status.GOOD, origin=_Origin.JOB)
    own = own.exclude(is_present=False).exclude(pk=made.pk)
    deleted = 0
    for backup in own[max(keep, 1) - 1 :]:
        try:
            with Folder(backup.folder) as folder:
                is_deleted = folder.delete(backup.name)
        except (FolderError, OSError):
            logger.warning("%s could not be deleted", backup.name)
            continue
        if not is_deleted:  # another folder is perhaps mounted now: the file can still exist
            Backup.objects.filter(pk=backup.pk).update(is_present=False)
            continue
        record(None, "backup deleted", backup, {"reason": f"more than {keep} backups"})
        backup.delete()
        deleted += 1
    return deleted


def check_folder():
    """Called often by the worker: tells `web` what is in the folder."""
    checked_at = backup_settings().checked_at
    if checked_at is None or timezone.now() - checked_at > CHECK_EVERY:
        check_folder_now()


def check_folder_now():
    if blocked():
        for backup in _lost():
            _failed(backup, STOPPED)
        return
    stored = backup_settings()
    if stored.pk is None:
        stored.save()
    problem = ""
    try:
        with Folder(stored.folder, create=True) as folder:
            _end_the_lost_ones(stored.folder)
            if not folder.is_writable():
                problem = "The worker has no right to write in the folder of the backups."
            _compare(stored.folder, folder.files())
        for name in _other_folders(stored.folder):
            _look_again(name)
    except (FolderError, OSError) as error:
        problem = str(error) if isinstance(error, FolderError) else explain(error)
        # Nobody can tell: neither present, nor deleted.
        Backup.objects.filter(place=_Place.ROOT).update(is_present=None)
    now = timezone.now()
    Backup.objects.filter(is_present=False, made_at__lt=now - MISSING_KEPT).delete()
    type(stored).objects.filter(pk=stored.pk).update(checked_at=now, problem=problem)


def _other_folders(current):
    rows = Backup.objects.filter(place=_Place.ROOT).exclude(folder=current).order_by()
    return set(rows.values_list("folder", flat=True))


def _look_again(name):
    """A folder that was used before: only what is already known is read."""
    try:
        with Folder(name) as folder:
            _compare(name, folder.files(), adds=False)
    except (FolderError, OSError):
        Backup.objects.filter(place=_Place.ROOT, folder=name).update(is_present=None)


def _compare(name, files, adds=True):
    known = Backup.objects.exclude(status__in=[_Status.FAILED, _Status.RUNNING])
    here = known.filter(place=_Place.ROOT, folder=name)
    here.filter(name__in=files).exclude(is_present=True).update(is_present=True)
    for backup in here.filter(name__in=files):
        size = files[backup.name]
        if backup.size == size:
            continue
        if backup.status == _Status.GOOD:
            _failed(backup, "The size of the file changed since: it is no longer a good backup.")
        else:
            Backup.objects.filter(pk=backup.pk).update(size=size)
    gone = here.exclude(name__in=files)
    gone.filter(origin=_Origin.FOUND).delete()
    gone.update(is_present=False)
    if not adds:
        return
    # Also one that runs, or that failed: it is never listed twice.
    listed = Backup.objects.filter(place=_Place.ROOT, folder=name).values_list("name", flat=True)
    for file in files.keys() - set(listed):
        size = files[file]
        values = {"place": _Place.ROOT, "folder": name, "is_present": True}
        # deploy/backup.sh wrote in this folder: it does not say where.
        same = known.filter(origin=_Origin.SCRIPT, name=file, size=size).first()
        if same:
            Backup.objects.filter(pk=same.pk).update(**values)
        elif made_at := _date(file):
            values |= {"origin": _Origin.FOUND, "status": _Status.FOUND}
            Backup.objects.create(name=file, size=size, made_at=made_at, **values)


def _date(name):
    try:
        found = datetime.strptime(FILE.fullmatch(name)[1], "%Y%m%d-%H%M%S")
    except ValueError:  # such as the month 13
        return None
    return found.replace(tzinfo=UTC)


def _lost():
    return Backup.objects.filter(status=_Status.RUNNING).exclude(job__status=Job.Status.RUNNING)


def _end_the_lost_ones(current):
    """Those of a worker that was stopped. A file that has its name was read completely before."""
    for backup in _lost():
        try:
            with Folder(backup.folder) as folder:
                folder.delete(f"{backup.name}.partial")
                size = folder.size(backup.name)
        except (FolderError, OSError):
            if backup.folder == current:
                raise  # nobody can tell for now
            size = 0
        if size:
            _succeeded(backup, size)
        else:
            _failed(backup, STOPPED)
