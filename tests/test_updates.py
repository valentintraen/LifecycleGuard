"""Check of the published versions (OPS-4): what is sent, to whom, and what a failure says."""

import json
import random
from datetime import timedelta

import pytest
from django.conf import settings
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from config_store.internet import InternetError, NotFound, Refused, Response
from jobs.models import Job, Schedule
from jobs.services import enqueue_alone, run_next
from system import importer, releases, services
from system.models import Updates
from system.releases import ReleaseError, key, newer, parse

ENABLED = {"is_enabled": True, "hours": 24, "next_run_at": timezone.now()}
ORDER = ["0.9.9", "v1.0.0-rc1", "v1.0.0-rc2", "v1.0.0-rc10", "v1.0.0", "v1.0.1-rc1", "v1.0.1"]
ORDER += ["v1.2.0", "v1.10.0", "v2.0.0-rc1", "v2.0.0"]


def refs(*names):
    return json.dumps([{"ref": f"refs/tags/{name}"} for name in names]).encode()


def test_order_of_the_versions():
    shuffled = ORDER[:]
    random.Random(1).shuffle(shuffled)
    assert sorted(shuffled, key=key) == ORDER
    assert key("1.0.0rc2") == key("v1.0.0-rc2") < key("1.0.0")


@pytest.mark.parametrize(
    "name", ["", "main", "v1", "v1.0", "1.0.0-beta1", "v1.0.0\n", "v1.0.0-rc", "v1.0.0-rc2-x"]
)
def test_other_tags_are_not_versions(name):
    assert key(name) is None


@pytest.mark.parametrize(
    ("installed", "expected"),
    [
        ("1.0.0rc1", "v1.1.0-rc1"),
        ("1.0.0", ""),
        ("0.9.0", "v1.0.0"),
        ("1.1.0rc1", ""),
        ("2.0.0", ""),
        ("unknown", None),
    ],
)
def test_newer_version(installed, expected):
    assert newer(["v1.1.0-rc1", "v1.0.0", "v1.0.0-rc2", "main"], installed) == expected


def test_answer_of_github():
    assert parse(refs("v1.0.0-rc2", "v1.0.0", "vendor", "v1.0.0-rc10")) == [
        "v1.0.0",
        "v1.0.0-rc10",
        "v1.0.0-rc2",
    ]
    for body in (b"", b"{}", b"[]", b"[1]", b'[{"ref": 1}]', b"<html>", refs("vendor"), b"\xff"):
        with pytest.raises(ReleaseError):
            parse(body)


@pytest.fixture
def github(monkeypatch):
    """What GitHub answers: a body, or an exception."""

    class Site:
        answer = refs("v0.0.1")
        calls = []
        proxy = None

        def meanwhile(self):
            """What happens while GitHub answers."""

        def fetch(self, host, path, proxy, *, headers, **limits):
            self.calls.append((host, path, headers))
            self.proxy = proxy
            self.meanwhile()
            if isinstance(self.answer, Exception):
                raise self.answer
            return Response(self.answer)

    site = Site()
    site.calls = []
    monkeypatch.setattr(importer, "fetch", site.fetch)
    return site


def check():
    enqueue_alone(None, Job.Type.VERSIONS)
    while run_next():
        pass
    return Job.objects.filter(type=Job.Type.VERSIONS).first()


def level():
    return next(row for _, rows in services.state() for row in rows if row.name == "Version")


def test_nothing_about_the_installation_is_sent(db, github):
    check()
    _, path, headers = github.calls[0]
    assert all(call == github.calls[0] for call in github.calls)  # the schedule asks too
    assert path == "/repos/valentintraen/LifecycleGuard/git/matching-refs/tags/v"
    assert services.version() not in str(headers) and set(headers) == {
        "Accept",
        "X-GitHub-Api-Version",
    }


def test_a_new_version_is_told_to_the_admins(admin_client, github):
    github.answer = refs("v99.0.0", "v98.0.0")
    assert check().status == "done"
    assert (level().level, level().label) == ("warning", "New version")
    assert "Version v99.0.0 of LifecycleGuard is available." in admin_client.get("/").text
    assert "v99.0.0 is available." in admin_client.get("/system/").text
    github.answer = refs("v0.0.1")
    check()
    assert level().label == "Up to date"
    # Nobody knows after a while, nor after a failure.
    Updates.objects.update(checked_at=timezone.now() - timedelta(days=4))
    assert level().label == "Unknown"


@pytest.mark.parametrize(
    "answer",
    [
        InternetError("The site could not be reached."),
        NotFound("x"),
        Refused("The site answered with the status 403."),
        b"[]",
        b"<html>",
    ],
)
def test_a_failure_is_unknown(admin_client, github, answer):
    check()
    assert level().label == "Up to date"
    github.answer = answer
    assert check().status == "failed"
    assert level().label == "Unknown" and Updates.objects.get().failure
    # What was already found stays true.
    Updates.objects.update(versions=["v99.0.0"])
    assert level().label == "New version"


@pytest.mark.parametrize("status", ["failed", "interrupted"])
def test_a_check_that_stops_is_unknown(admin_client, github, status):
    """The importer noted nothing."""
    check()
    assert level().label == "Up to date"
    now = timezone.now()
    values = {"started_at": now, "finished_at": now, "message": "It stopped."}
    Job.objects.create(type="versions", status=status, **values)
    assert level().label == "Unknown" and "It stopped." in level().details
    check()
    assert level().label == "Up to date"


def test_an_installed_version_that_is_not_understood(admin_client, github, monkeypatch):
    check()
    monkeypatch.setattr(services, "version", lambda: "1.0.dev")
    assert level().label == "Unknown"
    assert "The installed version is not understood." in level().details


def test_a_check_in_the_future_is_unknown(admin_client, github):
    check()
    Updates.objects.update(checked_at=timezone.now() + timedelta(days=9))
    assert level().label == "Unknown"


def test_the_proxy_is_used(admin_client, github, monkeypatch):
    monkeypatch.setattr(importer, "outbound_proxy", lambda: "the proxy")
    check()
    assert github.proxy == "the proxy"


def test_a_job_that_lasted_too_long_writes_nothing(admin_client, github):
    github.meanwhile = lambda: Job.objects.filter(status="running").update(status="interrupted")
    run_next()
    assert not Updates.objects.exists() and level().label == "Unknown"


def test_the_address_is_the_same_everywhere_and_is_not_a_setting(admin_client, github):
    script = (settings.BASE_DIR / "deploy/update.sh").read_text()
    assert f"\nSOURCE=https://github.com/{releases.REPOSITORY}.git\n" in script
    page = admin_client.get("/system/updates/").text
    assert f"github.com/{releases.REPOSITORY}" in page and '<input type="text"' not in page
    assert admin_client.post("/system/updates/", {"repository": "a/b"}).status_code == 405
    check()
    assert {call[:2] for call in github.calls} == {("api.github.com", releases.PATH)}


def test_nothing_is_checked_before_it_is_asked_for(admin_client, github):
    run_next()
    assert github.calls == [] and level().label == "Unknown"
    assert "The daily check is disabled in the schedules." in level().details
    admin_client.post("/schedules/versions/run/")
    run_next()
    assert len(github.calls) == 1 and level().label == "Up to date"


@pytest.mark.django_db(transaction=True)
def test_the_stored_token_is_erased():
    """From 1.0.0 rc3: the column disappears, and what was found elsewhere too."""
    executor = MigrationExecutor(connection)
    latest = executor.loader.graph.leaf_nodes()
    try:
        executor.migrate([("system", "0003_backups")])
        former = executor.loader.project_state([("system", "0003_backups")]).apps
        former.get_model("system", "Updates").objects.create(
            pk=1, repository="example/guard", encrypted_token="x", versions=["v99.0.0"]
        )
        Schedule.objects.update_or_create(type="versions", defaults=ENABLED)
        executor = MigrationExecutor(connection)
        executor.migrate([("system", "0004_update_source")])
        assert not Updates.objects.exists()
        assert Schedule.objects.get(type="versions").is_enabled
        with connection.cursor() as cursor:
            columns = connection.introspection.get_table_description(cursor, "system_updates")
        assert not {"encrypted_token", "repository"} & {column.name for column in columns}
    finally:
        MigrationExecutor(connection).migrate(latest)


@pytest.mark.django_db(transaction=True)
def test_a_check_stopped_by_an_empty_repository_stays_stopped():
    executor = MigrationExecutor(connection)
    latest = executor.loader.graph.leaf_nodes()
    try:
        executor.migrate([("system", "0003_backups")])
        Schedule.objects.update_or_create(type="versions", defaults=ENABLED)
        executor = MigrationExecutor(connection)
        executor.migrate([("system", "0004_update_source")])
        assert not Schedule.objects.get(type="versions").is_enabled
    finally:
        MigrationExecutor(connection).migrate(latest)
