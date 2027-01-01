"""Page "System state": what is not known is never presented as good."""

from datetime import UTC, datetime, timedelta

import pytest
from django.core.management import call_command
from django.test import Client
from django.utils import timezone

from accounts.roles import Role
from audit.models import AuditEntry
from inventory.models import Server
from jobs.models import Heartbeat, Job
from lifecycle.models import Import
from nvd import rules as nvd
from nvd.models import File, State
from scores.models import EpssFile
from system import services
from system.models import Backup, BackupSettings
from system.rules import (
    BAD,
    GOOD,
    UNKNOWN,
    WARNING,
    backup_level,
    backup_name,
    collection_level,
    data_level,
    queue_level,
)
from vulns.models import Source

NOW = datetime(2026, 12, 28, tzinfo=UTC)
DAY = timedelta(days=1)


@pytest.mark.parametrize(
    ("succeeded", "failed", "is_old", "level"),
    [
        (None, None, True, UNKNOWN),
        (None, None, False, UNKNOWN),
        (None, NOW, False, BAD),
        (NOW - DAY, None, False, GOOD),
        (NOW - DAY, NOW, False, WARNING),
        (NOW, NOW - DAY, False, GOOD),
        (NOW - DAY, None, True, BAD),
        (NOW - DAY, NOW, True, BAD),
    ],
)
def test_level_of_the_data(succeeded, failed, is_old, level):
    assert data_level(succeeded, failed, is_old)[0] == level


@pytest.mark.parametrize(
    ("age", "days", "level"),
    [
        (None, 7, UNKNOWN),
        (None, 0, UNKNOWN),
        (7, 7, GOOD),
        (8, 7, BAD),
        (8, 0, UNKNOWN),
        (2, 1, BAD),
        (-1, 7, UNKNOWN),  # in the future
    ],
)
def test_level_of_the_backup(age, days, level):
    made_at = None if age is None else NOW - age * DAY
    assert backup_level(made_at, days, NOW)[0] == level


@pytest.mark.parametrize("name", ["", "/srv/a.dump", "a/b", "../a", ".a", "a b", "a\n", "a" * 101])
def test_wrong_names_of_files(name):
    with pytest.raises(ValueError):
        backup_name(name)


def levels():
    return {row.name: (row.level, row.label) for _, rows in services.state() for row in rows}


def test_nothing_is_good_in_a_new_installation(db):
    found = levels()
    assert {"Worker", "Job queue", "Last backup", "Servers", "End of life", "NVD", "EPSS"} < set(
        found
    )
    assert {level for level, _ in found.values()} == {UNKNOWN}


def test_worker_and_queue(db):
    Heartbeat.objects.create(seen_at=timezone.now())
    assert levels()["Worker"][0] == levels()["Job queue"][0] == GOOD
    Heartbeat.objects.update(seen_at=timezone.now() - DAY)
    assert (levels()["Worker"][0], levels()["Job queue"][0]) == (BAD, UNKNOWN)
    Job.objects.create(type="eol_import")
    assert levels()["Job queue"] == (BAD, "Blocked")


def test_collections(db):
    server = Server.objects.create(name="web-1", address="192.0.2.1")
    now = timezone.now()
    assert levels()["Servers"] == (UNKNOWN, "Never collected")
    job = Job.objects.create(
        type="collect", server=server, status="failed", started_at=now, finished_at=now
    )
    assert levels()["Servers"] == (BAD, "Failed")
    job.pk = None
    job.status = "done"
    job.save()
    assert levels()["Servers"][0] == GOOD
    Job.objects.filter(status="done").update(started_at=now - 4 * DAY, finished_at=now - 4 * DAY)
    assert levels()["Servers"] == (WARNING, "Not complete")


@pytest.mark.parametrize(
    ("succeeded", "failed", "late", "servers", "active", "level"),
    [
        (NOW, 0, 0, 0, 0, UNKNOWN),
        (NOW - DAY, 0, 0, 2, 0, UNKNOWN),  # all suspended
        (None, 0, 2, 2, 2, UNKNOWN),
        (None, 1, 2, 2, 2, BAD),
        (NOW, 0, 1, 2, 2, WARNING),
        (NOW, 1, 0, 2, 2, WARNING),
        (NOW, 0, 0, 2, 2, GOOD),
    ],
)
def test_level_of_the_collections(succeeded, failed, late, servers, active, level):
    assert collection_level(succeeded, failed, late, servers, active)[0] == level


def finished(job_type, status, at, **fields):
    started = at - timedelta(minutes=5)
    return Job.objects.create(
        type=job_type, status=status, started_at=started, finished_at=at, **fields
    )


def row(name):
    return next(row for _, rows in services.state() for row in rows if row.name == name)


def test_a_server_that_is_suspended_is_not_up_to_date(db):
    server = Server.objects.create(name="web-1", address="192.0.2.1", is_suspended=True)
    finished("collect", "done", timezone.now(), server=server)
    assert levels()["Servers"][0] == UNKNOWN


@pytest.mark.parametrize("status", ["failed", "interrupted"])
def test_one_server_that_fails_is_told(db, status):
    now = timezone.now()
    for name in ("web-1", "web-2"):
        server = Server.objects.create(name=name, address="192.0.2.1")
        finished("collect", "done", now - DAY, server=server)
    failure = finished("collect", status, now - DAY / 2, server=server)
    finished("collect", "done", now, server=Server.objects.get(name="web-1"))
    assert levels()["Servers"] == (WARNING, "Not complete")
    assert "Servers whose last collection failed: 1." in row("Servers").details
    failure.delete()
    assert levels()["Servers"][0] == GOOD


@pytest.mark.parametrize(
    ("is_alive", "age", "level"),
    [
        (True, None, GOOD),
        (True, timedelta(hours=1), GOOD),
        (True, timedelta(hours=4), WARNING),
        (False, timedelta(0), BAD),
        (False, None, UNKNOWN),
    ],
)
def test_level_of_the_queue(is_alive, age, level):
    assert queue_level(is_alive, None if age is None else NOW - age, NOW)[0] == level


@pytest.mark.parametrize("name", ["EPSS", "Debian", "NVD"])
def test_old_data_is_never_good(db, name):
    old = timezone.now() - 40 * DAY
    values = {"imported_at": timezone.now(), "published_at": old}
    if name == "EPSS":
        EpssFile.objects.create(**values)
    elif name == "Debian":
        Source.objects.create(key="debian", **values)
    else:
        State.objects.create(requested_at=old, covered_until=old)
        File.objects.create(name=nvd.UPDATES, checked_at=timezone.now(), **values)
    assert levels()[name] == (BAD, "Too old")
    assert f"Last data: {old:%Y-%m-%d}." in row(name).details


def test_products_that_were_not_updated(db):
    now = timezone.now()
    Import.objects.create(generated_at=now, succeeded_at=now)
    job = finished("eol_import", "done", now, unknown=[{"component": "a", "reason": "b"}])
    assert levels()["End of life"] == (WARNING, "Not complete")
    Job.objects.filter(pk=job.pk).update(unknown=[])
    assert levels()["End of life"][0] == GOOD


@pytest.mark.parametrize("status", ["failed", "interrupted"])
@pytest.mark.parametrize("name", ["EPSS", "Debian", "NVD"])
def test_an_import_that_stops_is_not_up_to_date(db, name, status):
    """Its importer noted nothing."""
    now = timezone.now()
    job_type = {"EPSS": "epss_import", "Debian": "cve_import", "NVD": "nvd_update"}[name]
    assert levels()[name][0] == UNKNOWN
    failed = finished(job_type, status, now, message="It stopped.")
    assert levels()[name] == (BAD, "Failed") and "It stopped." in row(name).details
    good = {"imported_at": now - DAY / 4, "published_at": now - DAY / 4}
    if name == "EPSS":
        EpssFile.objects.create(**good)
    elif name == "Debian":
        Source.objects.create(key="debian", **good)
    else:
        State.objects.create(requested_at=now - DAY / 4, covered_until=now - DAY / 4)
        for year in nvd.years(now):
            File.objects.create(name=year, **good)
        File.objects.create(name=nvd.UPDATES, checked_at=now - DAY / 4, **good)
    assert levels()[name] == (WARNING, "Last import failed")
    # This part succeeded before the import stopped.
    Job.objects.filter(pk=failed.pk).update(started_at=now - DAY / 2)
    assert levels()[name] == (GOOD, "Up to date")
    assert any(text.startswith("Last data: ") for text in row(name).details)


def test_a_yearly_file_that_fails(db):
    now = timezone.now()
    File.objects.create(name="2025", failed_at=now, failure="No answer.")
    assert levels()["NVD"] == (BAD, "Failed") and "File 2025: No answer." in row("NVD").details
    State.objects.create(requested_at=now - DAY, covered_until=now)
    for year in nvd.years(now):
        File.objects.update_or_create(name=year, defaults={"imported_at": now})
    File.objects.create(name=nvd.UPDATES, checked_at=now + DAY)
    assert levels()["NVD"] == (WARNING, "Not complete")


def test_imports(db):
    now = timezone.now()
    Import.objects.create(generated_at=now, succeeded_at=now)
    EpssFile.objects.create(imported_at=now, published_at=now - 8 * DAY, failure="No answer.")
    found = levels()
    assert found["End of life"][0] == GOOD and found["EPSS"] == (BAD, "Too old")
    Job.objects.create(
        type="eol_import", status="failed", finished_at=now + DAY / 24, message="No answer."
    )
    assert levels()["End of life"] == (WARNING, "Last import failed")


def test_the_home_page_warns_the_admins_only(admin_client, make_user):
    viewer_client = Client()
    viewer_client.force_login(make_user("viewer", Role.VIEWER))

    def is_warned(client, text):
        return text in client.get("/").content.decode()

    assert is_warned(admin_client, "No backup is known")
    call_command("record_backup", "x.dump", "10")
    assert not is_warned(admin_client, "known backup")
    Backup.objects.update(made_at=NOW.replace(year=2020))
    assert is_warned(admin_client, "The last known backup is of 2020-12-28.")
    assert not is_warned(viewer_client, "known backup")
    assert admin_client.post("/system/backups/settings/", {"days": "0"}).status_code == 302
    assert BackupSettings.objects.get().days == 0
    assert AuditEntry.objects.filter(action="backup settings created").exists()
    assert not is_warned(admin_client, "known backup")


def test_the_page(admin_client):
    page = admin_client.get("/system/").content.decode()
    assert services.version() in page and "Never seen" in page and "Unknown" in page
    assert "/system/backups/" in page and "/system/updates/" in page and "Up to date" not in page
