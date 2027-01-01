"""Backups made by the application (OPS-6): what is not certain is never a good backup."""

import errno
import os
import stat
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import Client
from django.utils import timezone

from audit.models import AuditEntry
from jobs.models import Job, Schedule
from notify.watch import _backups as news
from system import backups, dumper, folders
from system.folders import Folder, FolderError, check_folder
from system.models import Backup, BackupSettings

DAY = timedelta(days=1)
LIST = "1; 0 1 TABLE DATA public inventory_server x"
# In the place of pg_dump and pg_restore. The real ones are tried by deploy/data-test.sh.
PG_DUMP = '#!/bin/sh\necho "$PGUSER $PGPASSWORD" >> {log}\n'
PG_DUMP += "echo \"$*\" > {log}.options\nprintf 'a complete backup'\n"
PG_RESTORE = '#!/bin/sh\n[ "$1" != --list ] || echo \'' + LIST + "'\ncat > /dev/null\n"


@pytest.fixture
def root(tmp_path, settings, monkeypatch, db):
    programs, folder = tmp_path / "bin", tmp_path / "root"
    programs.mkdir()
    folder.mkdir()
    settings.POSTGRES_PROGRAMS, settings.BACKUP_DIR = str(programs), "/srv/my backups"
    settings.BACKUP_DB_PASSWORD = "fictional-backup"
    monkeypatch.setattr(folders, "ROOT", str(folder))
    program(settings, "pg_dump", PG_DUMP.replace("{log}", str(tmp_path / "log")))
    program(settings, "pg_restore", PG_RESTORE)
    return folder


def program(settings, name, text):
    path = f"{settings.POSTGRES_PROGRAMS}/{name}"
    with open(path, "w") as file:
        file.write(text)
    os.chmod(path, 0o755)


def back_up(at=None):
    job = Job.objects.create(type="backup", status="running", started_at=timezone.now())
    if at:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(dumper.timezone, "now", lambda: at)
            status, message = dumper.run(job)
    else:
        status, message = dumper.run(job)
    now = at or timezone.now()
    Job.objects.filter(pk=job.pk).update(status=status, message=message, finished_at=now)
    return status, message


def names(folder):
    return sorted(os.listdir(folder))


def test_a_backup(root, tmp_path):
    status, message = back_up()
    backup = Backup.objects.get()
    assert status == "done" and backup.name in message
    assert (backup.status, backup.is_present, backup.size) == ("good", True, 17)
    assert backup.version == backups.version() and names(root) == [backup.name]
    [file] = root.iterdir()
    assert stat.S_IMODE(file.stat().st_mode) == 0o600
    # With its own account, whose password is not in the arguments.
    assert (tmp_path / "log").read_text() == "lifecycleguard_backup fictional-backup\n"
    # The application has none: one that cannot be read must not stop the backups.
    assert "--no-large-objects" in (tmp_path / "log.options").read_text().split()
    assert backups.state()[0] == "good" and news() == [] and backups.warnings() == []


@pytest.mark.django_db(transaction=True)
def test_a_backup_as_the_worker_makes_it(root):
    """Outside a transaction, that the other tests always have."""
    BackupSettings.objects.create(keep=1, folder="daily")
    for days in (1, 0):
        status, message = back_up(timezone.now() - DAY * days)
        assert status == "done", message
    assert len(names(root / "daily")) == 1


FAILURES = {
    "disk": ("pg_dump", "echo 'could not write: No space left on device' >&2; exit 1", "is full"),
    "password": ("pg_dump", "echo 'password authentication failed' >&2; exit 1", "refuses"),
    "other": ("pg_dump", "echo 'secret-detail' >&2; exit 1", "see the log"),
    "cut": ("pg_restore", "exit 1", "see the log"),
    "empty": ("pg_restore", "echo nothing", "not complete"),
    "missing": ("pg_dump", None, "not in this image"),
    "long": ("pg_dump", "exec sleep 5", "too long"),
}


@pytest.mark.parametrize("case", FAILURES)
def test_a_failure_leaves_no_file_and_keeps_the_former_ones(root, settings, monkeypatch, case):
    BackupSettings.objects.create(keep=1)
    now = timezone.now()
    back_up(now - DAY)
    former = names(root)
    name, code, text = FAILURES[case]
    if code is None:
        os.unlink(f"{settings.POSTGRES_PROGRAMS}/{name}")
    else:
        program(settings, name, f"#!/bin/sh\n{code}\n")
    monkeypatch.setattr(dumper, "SECONDS", 1 if case == "long" else 60)
    status, message = back_up()
    assert status == "failed" and text in message and "secret-detail" not in message
    assert names(root) == former and Backup.objects.filter(status="good").count() == 1
    assert backups.state()[:2] == ("warning", "Last backup failed")
    assert backups.warnings() == [("The last backup failed.", "backup_list")]
    [item] = news()
    assert text in item.text
    back_up()  # another failure is not told again
    assert [row.key for row in news()] == [item.key]


def test_a_backup_that_was_never_made_is_a_failure(root, settings):
    program(settings, "pg_dump", "#!/bin/sh\nexit 1\n")
    back_up()
    assert backups.state()[:2] == ("bad", "Failed") and len(news()) == 1


def test_a_worker_that_was_killed(root):
    now = timezone.now()
    lost = Job.objects.create(type="backup", status="interrupted")
    values = {"made_at": now, "status": "running", "origin": "job", "place": "root", "job": lost}
    Backup.objects.create(name="lifecycleguard-20260101-000000.dump", **values)
    Backup.objects.create(name="lifecycleguard-20260102-000000.dump", **values)
    (root / "lifecycleguard-20260101-000000.dump.partial").write_text("cut")
    (root / "lifecycleguard-20260102-000000.dump").write_text("renamed, therefore complete")
    dumper.check_folder_now()
    assert names(root) == ["lifecycleguard-20260102-000000.dump"]
    found = dict(Backup.objects.values_list("name", "status"))
    assert list(found.values()).count("good") == 1
    assert found["lifecycleguard-20260101-000000.dump"] == "failed"


def test_the_backup_that_runs_is_left_alone(root):
    job = Job.objects.create(type="backup", status="running")
    name = "lifecycleguard-20260101-000000.dump"
    Backup.objects.create(
        name=name, made_at=timezone.now(), status="running", place="root", job=job
    )
    (root / f"{name}.partial").write_text("x")
    dumper.check_folder_now()
    assert names(root) == [f"{name}.partial"] and Backup.objects.get().status == "running"
    assert backups.last_backup() is None


def test_rotation(root):
    BackupSettings.objects.create(keep=2)
    (root / "lifecycleguard-20200101-000000.dump").write_text("of the script")
    (root / "mine.txt").write_text("x")
    now = timezone.now()
    for days in (4, 3, 2, 1):
        assert back_up(now - days * DAY)[0] == "done"
    kept = names(root)
    assert len(kept) == 4 and "mine.txt" in kept
    assert "lifecycleguard-20200101-000000.dump" in kept
    assert Backup.objects.filter(origin="job").count() == 2
    assert AuditEntry.objects.filter(action="backup deleted").count() == 2


def test_a_file_that_was_not_there_is_not_told_as_deleted(root, tmp_path, monkeypatch):
    BackupSettings.objects.create(keep=1)
    now = timezone.now()
    back_up(now - 2 * DAY)
    former = Backup.objects.get()
    other = tmp_path / "other"  # mounted in the place of the first one
    other.mkdir()
    monkeypatch.setattr(folders, "ROOT", str(other))
    assert back_up(now - DAY)[0] == "done"
    former.refresh_from_db()
    assert former.is_present is False and names(root) == [former.name]
    assert not AuditEntry.objects.filter(action="backup deleted").exists()


def test_the_last_one_is_never_deleted(root):
    BackupSettings.objects.create(keep=1)
    BackupSettings.objects.update(keep=0)  # not allowed by the form
    back_up()
    assert len(names(root)) == 1


def test_the_new_one_is_kept_when_the_clock_went_back(root):
    BackupSettings.objects.create(keep=1)
    back_up(timezone.now() + 9 * DAY)
    status, message = back_up()
    assert status == "done" and names(root) == [Backup.objects.get().name]
    assert Backup.objects.get().name in message


def test_a_worker_that_stops_after_the_end_of_the_file_is_not_a_failure(root):
    back_up()
    Job.objects.update(status="interrupted", finished_at=timezone.now(), message="It stopped.")
    assert backups.failure() is None and news() == []


def test_a_folder_that_cannot_be_used_is_told_without_a_schedule(root, admin_client):
    back_up()
    root.rename(root.with_name("gone"))
    dumper.check_folder_now()
    assert backups.failure() is None
    assert backups.state()[:2] == ("warning", "Folder cannot be used")
    assert backups.warnings() == [(backups.folder_problem()[1], "backup_list")]
    assert [item.text for item in news()] == [backups.folder_problem()[1]]
    assert "The last backup failed." not in admin_client.get("/").text


@pytest.mark.parametrize("folder", ["", "former"])
def test_a_lost_backup_does_not_stop_the_check(root, settings, folder):
    Backup.objects.create(name="x.dump", made_at=timezone.now(), status="running", folder="former")
    BackupSettings.objects.create(folder=folder)
    if folder:  # the folder is opened again, or created
        dumper.check_folder_now()
    else:
        settings.BACKUP_DIR = ""
        dumper.check_folder_now()
    assert Backup.objects.get().status == "failed"


def test_a_former_folder_is_cleaned_too(root):
    BackupSettings.objects.create(keep=1, folder="a/b")
    back_up(timezone.now() - DAY)
    assert len(names(root / "a/b")) == 1
    BackupSettings.objects.update(folder="c")
    back_up()
    assert names(root / "a/b") == [] and len(names(root / "c")) == 1


@pytest.mark.parametrize(
    "text",
    [
        "..",
        "../x",
        "a/../b",
        "/etc",
        "a//b",
        "a/",
        ".a",
        "a b",
        "a\n",
        "$(id)",
        "é",
        "a/b/c/d",
        "-a",
    ]
    + ["a" * 65, "a\\b", "~"],
)
def test_wrong_folders(root, admin_client, text):
    with pytest.raises(ValueError):
        check_folder(text)
    page = admin_client.post("/system/backups/settings/", {"folder": text, "keep": 7, "days": 7})
    # The spaces around a text are removed by the form.
    assert page.status_code == (302 if text == "a\n" else 200)
    if text != "a\n":
        BackupSettings.objects.create(folder=text[:200])  # even if it is in the database
        with pytest.raises(ValueError):
            back_up()
        assert names(root) == []


@pytest.mark.parametrize("where", ["root", "first", "second"])
def test_a_link_is_never_followed(root, tmp_path, monkeypatch, where):
    outside = tmp_path / "outside"
    (outside / "b").mkdir(parents=True)
    if where == "root":
        (tmp_path / "link").symlink_to(root)
        monkeypatch.setattr(folders, "ROOT", str(tmp_path / "link"))
    elif where == "first":
        (root / "a").symlink_to(outside)
    else:
        (root / "a").mkdir()
        (root / "a/b").symlink_to(outside)
    BackupSettings.objects.create(folder="a/b")
    status, message = back_up()
    assert status == "failed" and "is a link" in message
    assert names(outside) == ["b"] and names(outside / "b") == []


def test_a_link_that_replaces_the_folder_meanwhile(root, tmp_path):
    (tmp_path / "outside").mkdir()
    with Folder("a", create=True) as folder:
        (root / "a").rename(root / "former")
        (root / "a").symlink_to(tmp_path / "outside")
        os.close(folder.new("x"))
    assert names(tmp_path / "outside") == [] and names(root / "former") == ["x"]


def test_a_file_that_exists_is_never_replaced(root):
    (root / "a.partial").write_text("x")
    (root / "a").write_text("former")
    (root / "b").symlink_to(root / "c")
    with Folder() as folder:
        with pytest.raises(FileExistsError):
            folder.rename("a.partial", "a")
        for name in ("a", "b"):
            with pytest.raises(FileExistsError):
                folder.new(name)
        assert folder.size("b") is None
    assert (root / "a").read_text() == "former"


def test_a_folder_that_is_not_mounted(root, monkeypatch):
    BackupSettings.objects.create()
    Schedule.objects.create(type="backup", is_enabled=True, hours=24)
    back_up()
    monkeypatch.setattr(folders, "ROOT", "/dev/null")
    dumper.check_folder_now()
    assert Backup.objects.get().is_present is None  # nobody can tell: not "deleted"
    assert "is not mounted" in backups.state()[3][1]
    assert backups.state()[0] == "warning" and len(news()) == 1
    status, message = back_up()
    assert status == "failed" and "is not mounted" in message


@pytest.mark.parametrize(
    ("code", "text"),
    [
        (errno.ENOSPC, "is full"),
        (errno.EDQUOT, "is full"),
        (errno.EROFS, "no right"),
        (errno.EACCES, "no right"),
        (errno.ELOOP, "a link"),
        (errno.EIO, "cannot be used"),
    ],
)
def test_the_disk_says_no(root, monkeypatch, code, text):
    def refuse(*args):
        raise OSError(code, "x")

    monkeypatch.setattr(Folder, "new", refuse)
    status, message = back_up()
    assert status == "failed" and text in message
    assert Backup.objects.get().failure == message


def test_files_of_the_folder(root):
    call_command("record_backup", "lifecycleguard-20260103-000000.dump", "5")
    (root / "lifecycleguard-20260103-000000.dump").write_text("12345")  # the script, here
    (root / "lifecycleguard-20260104-000000.dump").write_text("x")
    (root / "lifecycleguard-20260105-000000.dump").write_text("")
    (root / "lifecycleguard-20261305-000000.dump").write_text("no such month")
    (root / "lifecycleguard-20260106-000000.dump.partial").write_text("x")
    (root / "lifecycleguard-20260107-000000.dump").symlink_to("/etc/passwd")
    dumper.check_folder_now()
    script, found = Backup.objects.filter(origin="script").get(), Backup.objects.get(origin="found")
    assert (script.place, script.is_present) == ("root", True)
    assert found.made_at == datetime(2026, 1, 4, tzinfo=UTC) and found.status == "found"
    assert Backup.objects.count() == 2
    # Nobody read this file: it is not a good backup.
    script.delete()
    assert backups.last_backup() is None
    os.unlink(root / found.name)
    os.unlink(root / script.name)
    dumper.check_folder_now()
    assert not Backup.objects.exists()


def test_a_file_that_was_deleted_is_not_the_last_backup(root):
    back_up()
    backup = Backup.objects.get()
    os.unlink(root / backup.name)
    dumper.check_folder_now()
    backup.refresh_from_db()
    assert backup.is_present is False and backups.last_backup() is None
    assert backups.command(backup) == ""


def test_the_folder_is_looked_at_from_time_to_time(root, monkeypatch):
    calls = []
    monkeypatch.setattr(dumper, "check_folder_now", lambda: calls.append(1))
    dumper.check_folder()
    BackupSettings.objects.create(checked_at=timezone.now())
    dumper.check_folder()
    assert calls == [1]


def test_nothing_is_offered_without_a_folder(admin_client, settings):
    settings.BACKUP_DIR = ""
    page = admin_client.get("/system/backups/").content.decode()
    assert "docs/backup.md" in page and "Back up now" not in page
    assert 'name="folder"' not in admin_client.get("/system/backups/settings/").content.decode()
    admin_client.post("/system/backups/run/")
    admin_client.post("/schedules/backup/run/")
    assert not Job.objects.exists()
    dumper.check_folder_now()
    assert not BackupSettings.objects.exists()
    job = Job.objects.create(type="backup", status="running")
    assert dumper.run(job)[0] == "failed"


def test_a_backup_that_is_asked_for(root, admin_client):
    admin_client.post("/system/backups/run/")
    admin_client.post("/system/backups/run/")  # already queued
    assert Job.objects.get().type == "backup"
    assert AuditEntry.objects.filter(action="Backup requested").count() == 1
    page = admin_client.get("/system/backups/").content.decode()
    assert "A backup is running" in page
    values = {"folder": "daily", "keep": 3, "days": 2}
    assert admin_client.post("/system/backups/settings/", values).status_code == 302
    entry = AuditEntry.objects.get(action="backup settings created")
    assert entry.details == values
    for keep in ("0", "366", ""):
        page = admin_client.post("/system/backups/settings/", values | {"keep": keep})
        assert page.status_code == 200


def test_the_command_and_what_would_be_lost(root, admin_client, admin):
    BackupSettings.objects.create(folder="daily")
    back_up(timezone.now() - DAY)
    for _ in range(3):
        AuditEntry.objects.create(author=admin, action="x", object_type="x", object_name="x")
    Job.objects.create(type="collect", status="done", finished_at=timezone.now())
    backup = Backup.objects.get()
    text = f"deploy/restore.sh '/srv/my backups/daily/{backup.name}'"
    assert backups.command(backup) == text
    page = admin_client.get("/system/backups/").content.decode()
    assert "deploy/restore.sh &#x27;/srv/my backups/daily/lifecycleguard-" in page
    number = AuditEntry.objects.count()  # with the login
    assert number >= 3 and f"lines of the audit log: {number}, collections: 1." in page
    assert "ENCRYPTION_KEY is not in the backups" in page
    # No way to restore or to download it.
    assert backup.name not in "".join(part for part in page.split('"') if part.startswith("/"))


def test_a_more_recent_backup_has_no_command(root, admin_client):
    back_up()
    Backup.objects.update(version="99.0.0")
    page = admin_client.get("/system/backups/").content.decode()
    assert "Made by a more recent version" in page and "deploy/restore.sh &" not in page


def test_backups_of_the_script(admin_client):
    call_command("record_backup", "--default-folder", "a.dump", "10")
    page = admin_client.get("/system/backups/").content.decode()
    assert "Replace FOLDER" not in page  # its folder is known
    call_command("record_backup", "b.dump", "2097152")
    assert [backups.command(row) for row in Backup.objects.all()] == [
        "deploy/restore.sh FOLDER/b.dump",
        "deploy/restore.sh backups/a.dump",
    ]
    assert "Replace FOLDER with the folder" in admin_client.get("/system/backups/").content.decode()
    assert backups.last_backup().version == backups.version()
    for name, size in (("/srv/x.dump", "10"), ("x.dump", "0"), ("x.dump", "-5")):
        with pytest.raises(CommandError):
            call_command("record_backup", "--", name, size)
    assert Backup.objects.count() == 2


def test_the_supervision_only_watches_the_backups_that_are_scheduled(root, settings):
    assert "backups" not in backups_check()
    schedule = Schedule.objects.create(type="backup", is_enabled=True, hours=24)
    assert backups_check()["backups"] == "unknown"
    back_up()
    assert backups_check()["backups"] == "ok"
    program(settings, "pg_dump", "#!/bin/sh\nexit 1\n")
    back_up()
    assert backups_check()["backups"] == "problem"
    # Runs that are missed are told, even without the warning of the home page.
    Backup.objects.filter(status="failed").delete()
    Job.objects.all().delete()
    BackupSettings.objects.update(days=0)
    Backup.objects.update(made_at=timezone.now() - 3 * DAY)
    assert backups_check()["backups"] == "problem"
    assert backups.warnings() and len(news()) == 1
    schedule.is_enabled = False
    schedule.save()
    assert "backups" not in backups_check()


def backups_check():
    from system import services

    return services.checks()


def test_the_former_address(admin_client):
    assert admin_client.get("/system/backup/").url == "/system/backups/"
    page = Client().get("/system/backups/")
    assert page.status_code == 302 and "/login/" in page.url


def test_a_folder_error_is_a_text_for_a_person(root):
    with pytest.raises(FolderError, match="does not exist"):
        Folder("nothing").__enter__()


def test_a_file_that_changed_is_no_longer_a_good_backup(root):
    back_up()
    [file] = root.iterdir()
    file.write_text("x")
    dumper.check_folder_now()
    dumper.check_folder_now()
    backup = Backup.objects.get()  # listed once
    assert backup.status == "failed" and "size" in backup.failure
    assert backups.state()[0] == "bad" and backups.command(backup) == ""


def test_a_backup_that_runs_is_not_listed_twice(root):
    (root / "lifecycleguard-20260101-000000.dump").write_text("x")
    name, job = "lifecycleguard-20260101-000000.dump", Job.objects.create(type="backup")
    Job.objects.update(status="running")
    values = {"name": name, "made_at": timezone.now(), "place": "root", "job": job}
    Backup.objects.create(status="running", **values)
    dumper.check_folder_now()
    assert Backup.objects.get().status == "running"


def test_a_failure_is_told_when_the_clock_was_ahead(root, settings):
    back_up(timezone.now() + 9 * DAY)
    assert backups.failure() is None
    program(settings, "pg_dump", "#!/bin/sh\nexit 1\n")
    back_up()
    assert backups.failure() and backups.warnings()


def test_a_schedule_without_its_folder_is_a_problem(root, settings):
    back_up()
    Schedule.objects.create(type="backup", is_enabled=True, hours=24)
    settings.BACKUP_DIR = ""
    assert backups_check()["backups"] == "problem"
    assert backups.warnings() == [(backups.NOT_SET, "backup_list")] and len(news()) == 1


def test_nothing_is_written_after_the_job_was_stopped(root, monkeypatch):
    """Its worker was too slow: another one may have started."""

    def stop(*arguments, **options):
        Job.objects.update(status="interrupted")
        return LIST.encode()

    monkeypatch.setattr(dumper, "_program", stop)
    with pytest.raises(BaseException, match=""):
        back_up()
    assert names(root) == [] and Backup.objects.get().status == "failed"


def test_two_backups_at_once(root):
    own = connection.get_connection_params()
    own = {key: own[key] for key in ("dbname", "user", "password", "host", "port") if key in own}
    with psycopg.connect(**own, application_name="pg_dump"):
        status, message = back_up()
    assert status == "failed" and "Another backup is running" in message


def test_those_of_the_script_are_never_deleted(root):
    BackupSettings.objects.create(keep=1)
    now = timezone.now()
    for days in (3, 2):
        name = f"lifecycleguard-{now - days * DAY:%Y%m%d-%H%M%S}.dump"
        (root / name).write_text("x")
        values = {"origin": "script", "place": "root", "is_present": True, "size": 1}
        Backup.objects.create(name=name, made_at=now - days * DAY, **values)
    back_up()
    assert len(names(root)) == 3
