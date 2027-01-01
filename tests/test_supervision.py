"""Address for a supervision tool (OPS-5): three words, and a code. What is unknown is not "ok"."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from django.db import OperationalError
from django.utils import timezone

from api.models import Token
from inventory.models import Server, Tag
from jobs.models import Heartbeat, Job
from lifecycle.models import Import
from system import services
from system.rules import (
    BAD,
    GOOD,
    NOT_KNOWN,
    OK,
    PROBLEM,
    UNKNOWN,
    WARNING,
    Row,
    age_check,
    import_check,
    worker_check,
    worst,
)

NOW = datetime(2026, 12, 28, tzinfo=UTC)
DAY = timedelta(days=1)
URL = "/api/v1/status/"


@pytest.mark.parametrize(
    ("checks", "expected"),
    [
        ([OK, OK], OK),
        ([OK, NOT_KNOWN], NOT_KNOWN),
        ([NOT_KNOWN, PROBLEM, OK], PROBLEM),
        ([], NOT_KNOWN),
    ],
)
def test_the_worst_one_is_told(checks, expected):
    assert worst(checks) == expected


@pytest.mark.parametrize(
    ("level", "succeeded", "failed", "imported", "age"),
    [
        (GOOD, NOW, None, OK, OK),
        (GOOD, NOW, NOW - DAY, OK, OK),  # it failed, then succeeded
        (WARNING, NOW - DAY, NOW, PROBLEM, OK),
        (WARNING, NOW, None, PROBLEM, OK),  # not complete
        (BAD, NOW - 9 * DAY, None, OK, PROBLEM),  # too old
        (BAD, NOW - 9 * DAY, NOW, PROBLEM, PROBLEM),
        (BAD, None, NOW, PROBLEM, NOT_KNOWN),
        (UNKNOWN, None, None, NOT_KNOWN, NOT_KNOWN),
    ],
)
def test_checks_of_the_data(level, succeeded, failed, imported, age):
    row = Row("x", level, "x", succeeded, failed)
    assert (import_check(row), age_check(row)) == (imported, age)


def test_old_data_that_is_not_complete_has_two_problems():
    row = Row("x", BAD, "Too old", NOW - 9 * DAY, is_partial=True)
    assert (import_check(row), age_check(row)) == (PROBLEM, PROBLEM)


@pytest.mark.parametrize(
    ("level", "expected"),
    [(GOOD, OK), (WARNING, PROBLEM), (BAD, PROBLEM), (UNKNOWN, NOT_KNOWN), ("other", PROBLEM)],
)
def test_check_of_the_worker(level, expected):
    assert worker_check(Row("x", level, "x")) == expected


@pytest.fixture
def make(db):
    def do(role=Token.SUPERVISION, **fields):
        token = Token(name=f"Tool {Token.objects.count()}", role=role)
        token.expires_on = timezone.now().date()
        secret = token.renew()
        for name, value in fields.items():
            setattr(token, name, value)
        token.save()
        return {"Authorization": f"Bearer {secret}"}

    return do


@pytest.fixture
def look(client, make):
    headers = make()

    def do(code):
        answer = client.get(URL, headers=headers)
        assert answer.status_code == code, answer.content
        assert "no-store" in answer["Cache-Control"]
        found = answer.json()
        # Nothing else: no name, date, version or message.
        assert found.keys() == {"status", "checks"}
        assert found["checks"].keys() == {"worker", "imports", "data"}
        assert {found["status"], *found["checks"].values()} <= {OK, PROBLEM, NOT_KNOWN}
        return [found["status"], *found["checks"].values()]

    return do


@pytest.fixture
def rows(db, monkeypatch):
    """The public data of the page, that a test can change."""
    now = timezone.now()
    found = [Row(name, GOOD, "Up to date", now) for name in ("End of life", "NVD")]
    monkeypatch.setattr(services, "_public_data", lambda: found)
    Heartbeat.objects.create(pk=1, seen_at=now)
    return found


def test_a_new_installation_is_not_ok(look):
    assert look(503) == [NOT_KNOWN] * 4


def test_everything_is_ok(rows, look):
    assert look(200) == [OK] * 4


def test_a_stopped_worker(rows, look):
    Heartbeat.objects.update(seen_at=timezone.now() - timedelta(hours=1))
    assert look(503) == [PROBLEM, PROBLEM, OK, OK]


def test_a_failed_import_and_old_data(rows, look):
    now = timezone.now()
    rows[1] = Row("NVD", WARNING, "Last import failed", now - DAY, now, ("secret detail",))
    assert look(503) == [PROBLEM, OK, PROBLEM, OK]
    rows[1] = Row("NVD", BAD, "Too old", now - 9 * DAY)
    assert look(503) == [PROBLEM, OK, OK, PROBLEM]


def test_the_real_rows_are_those_of_the_page(look):
    """An import that never ran is unknown on the page, and here."""
    now = timezone.now()
    Heartbeat.objects.create(pk=1, seen_at=now)
    Import(generated_at=now, succeeded_at=now).save()
    levels = {row.name: row.level for _, rows in services.state() for row in rows}
    assert levels["Worker"] == GOOD and UNKNOWN in levels.values()
    assert look(503) == [NOT_KNOWN, OK, NOT_KNOWN, NOT_KNOWN]
    Job.objects.create(
        type="nvd_update", status="failed", message="secret", started_at=now, finished_at=now
    )
    assert look(503) == [PROBLEM, OK, PROBLEM, NOT_KNOWN]


def test_only_its_own_token_opens_it(rows, client, admin_client, make):
    Server.objects.create(name="web-1", address="192.0.2.1")
    past = timezone.now() - 2 * DAY
    refused = [{}, {"Authorization": "Bearer lcg_x"}]
    refused += [make(revoked_at=past), make(expires_on=past.date())]
    for headers in refused:
        assert client.get(URL, headers=headers).status_code == 401
    assert admin_client.get(URL).status_code == 401  # a session gives no right
    for role in ("viewer", "manager"):
        assert client.get(URL, headers=make(role)).status_code == 403
    headers = make()
    assert client.post(URL, headers=headers).status_code == 405
    assert client.get(f"{URL}?x=1", headers=headers).status_code == 400


def test_its_token_opens_nothing_else(client, admin_client, make):
    server = Server.objects.create(name="web-1", address="192.0.2.1")
    tag = Tag.objects.create(name="Web")
    tag.servers.add(server)
    headers = make()
    Token.objects.get().tags.add(tag)  # even if it had one
    for path in ("servers/", f"servers/{server.pk}/", f"servers/{server.pk}/cves/", "x"):
        assert client.get(f"/api/v1/{path}", headers=headers).status_code == 403
    body = {"servers": [server.pk]}
    url = "/api/v1/collections/"
    answer = client.post(url, body, content_type="application/json", headers=headers)
    assert answer.status_code == 403 and not Job.objects.exists()


def test_the_database_does_not_answer(client, make, monkeypatch, caplog):
    headers = make()

    def fail(*args):
        raise OperationalError("connection to db.example.com refused")

    for place in ("system.services.checks", "api.access.token_of"):
        with monkeypatch.context() as broken:
            broken.setattr(place, fail)
            answer = client.get(URL, headers=headers)
        assert answer.status_code == 503
        assert "db.example.com" not in answer.content.decode() and "db.example.com" in caplog.text


def test_the_pages_of_the_tokens(admin_client):
    day = timezone.now().date() + DAY
    tag = Tag.objects.create(name="Web")
    data = {"name": "Supervision", "role": "status", "expires_on": day}
    page = admin_client.post("/api-tokens/new/", data | {"tags": [tag.pk]}).content.decode()
    assert "choose no tag" in page and not Token.objects.exists()
    assert admin_client.post("/api-tokens/new/", data).status_code == 200
    token = Token.objects.get()
    page = admin_client.get("/api-tokens/").content.decode()
    assert "Supervision only" in page and "only reads the state" in page
    assert f"/api-tokens/{token.pk}/revoke/" in page and f'"/api-tokens/{token.pk}/"' not in page
    assert admin_client.get(f"/api-tokens/{token.pk}/").status_code == 404
    # It needs no tag: the admins are not warned.
    assert "API tokens that see no server" not in admin_client.get("/").content.decode()
    assert "secret" not in json.dumps(token.audit_fields())


def test_every_public_data_counts(db, look, monkeypatch):
    """The real rows, all good, except one."""
    now = timezone.now()
    Heartbeat.objects.create(pk=1, seen_at=now)
    names = [row.name for row in services._public_data()]
    assert len(names) > 4 and {"End of life", "NVD", "EPSS", "Debian"} <= set(names)
    good = [Row(name, GOOD, "Up to date", now) for name in names]
    for number, name in enumerate(names):
        for wrong, expected in (
            (Row(name, WARNING, "x", now - DAY, now), [PROBLEM, OK]),
            (Row(name, BAD, "x", now - 9 * DAY), [OK, PROBLEM]),
        ):
            rows = [*good[:number], wrong, *good[number + 1 :]]
            monkeypatch.setattr(services, "_public_data", lambda rows=rows: rows)
            assert look(503) == [PROBLEM, OK, *expected], name


def test_old_and_incomplete_data_of_the_base(db):
    """Too old hides "Not complete" on the page, not here."""
    row = services._import("X", NOW - 9 * DAY, [], True, None, "", ["Years missing."])
    assert (row.level, import_check(row), age_check(row)) == (BAD, PROBLEM, PROBLEM)
