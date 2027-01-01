"""Download and retention of the audit log (SEC-10)."""

import csv
import io
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier, Event

import pytest
from django.db import IntegrityError, connection, transaction
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from accounts.models import User
from audit import retention
from audit.changes import delete
from audit.forms import RetentionForm
from audit.log import record
from audit.models import AuditEntry, Retention
from catalog.models import Component
from config.files import csv_lines, without_formula
from exemptions import services as exemptions
from exemptions.models import Exemption
from inventory.models import Server, Tag
from jobs.services import OFTEN

from .test_api_search import mark
from .test_cves import packages  # noqa: F401
from .test_dashboards import add, fleet, install  # noqa: F401
from .test_inventory import KEY, PASSPHRASE, SSH_PASSWORD, profile_data
from .test_webhooks import FORM, HEADERS

DOWNLOAD, RETENTION = "/audit/download/", "/audit/retention/"
DAY = timedelta(days=1)


@pytest.fixture
def admin_client(admin_client):
    AuditEntry.objects.all().delete()  # its login
    return admin_client


def entry(age=0, action="Tag created", **fields):
    """An entry made some days ago."""
    values = {"author_name": "alice", "object_type": "tag", "object_name": "Web"} | fields
    row = AuditEntry.objects.create(action=action, **values)
    AuditEntry.objects.filter(pk=row.pk).update(created_at=timezone.now() - age * DAY)
    return row


def fetch(client, name, start=30, end=0):
    today = timezone.now().date()
    data = {"start": today - start * DAY, "end": today - end * DAY, "format": name}
    answer = client.post(DOWNLOAD, data)
    assert answer.status_code == 200 and answer.streaming, answer.content
    assert answer["Content-Disposition"].startswith("attachment;")
    assert "no-store" in answer["Cache-Control"]
    return b"".join(answer.streaming_content).decode()


def rows_of(text):
    assert text[0] == "\ufeff"
    return list(csv.reader(io.StringIO(text[1:], newline="")))


# Formulas


@pytest.mark.parametrize("sign", ["=", "+", "-", "@", "＝", "＋", "－", "＠"])
def test_no_formula(sign):
    attack = f"{sign}cmd|' /C calc'!A0"
    for before in ("", " ", "\t", "\n", "\r", "a;", "a; ", "a\n", "a\t", 'a;"', 'a\n" "', '"'):
        assert f"{sign}cmd" in without_formula(before + attack)
        assert f"'{sign}cmd" in without_formula(before + attack), repr(before)


@pytest.mark.parametrize("text", ["", "web-1", "a = b", "2026-12-29", "1.0-1+deb12", "a@b", "é"])
def test_other_texts_are_exact(text):
    assert without_formula(text) == text


@pytest.mark.parametrize("separator", [",", ";", "\t"])
def test_no_formula_whatever_the_separator_of_the_spreadsheet(separator):
    value = 'x";=1+1;"\n=2+2\t@SUM(1);"=3+3;""=4;\'=5'
    text = "".join(csv_lines([["first", value, value]]))[1:]
    for quoting in (csv.QUOTE_MINIMAL, csv.QUOTE_NONE):
        for row in csv.reader(io.StringIO(text), delimiter=separator, quoting=quoting):
            cells = [re.sub(r"^[\s\"]+", "", cell) for cell in row]
            assert not [cell for cell in cells if cell.startswith(("=", "+", "-", "@"))]


# Download


def test_the_two_formats(admin_client):
    details = {"name": ["=1+1", "é\nb"], "number": 3}
    entry(3, details=details)
    entry(author_name="", object_name="=SUM(1)")
    today = timezone.now().date()
    head, first, second = rows_of(fetch(admin_client, "csv"))
    assert head[0] == "Date (UTC)" and len(head) == len(first) == 6
    assert first[1:] == ["alice", "Tag created", "tag", "Web", "name: =1+1 → é\nb\nnumber: 3"]
    assert second[1] == "" and second[4] == "'=SUM(1)" and second[0].startswith(f"{today}T")
    # The first download is in the second file.
    first, second, third = json.loads(fetch(admin_client, "json"))
    assert first["details"] == details and first["author"] == "alice"
    assert second["object"] == "=SUM(1)" and second["author"] is None
    assert third["action"] == "audit log downloaded"


def test_each_download_is_in_the_log(admin_client):
    entry()
    fetch(admin_client, "json", start=5, end=0)
    found = AuditEntry.objects.first()
    today = timezone.now().date()
    assert found.action == "audit log downloaded" and found.author_name
    assert found.details == {
        "from": f"{today - 5 * DAY}",
        "to": f"{today}",
        "format": "json",
        "entries": 1,
    }


def test_only_the_days_asked_for(admin_client):
    for hour, name in ((0, "first"), (23, "last")):
        row = entry(object_name=name)
        moment = datetime(2026, 5, 10 if hour == 0 else 12, hour, 59 if hour else 0, tzinfo=UTC)
        AuditEntry.objects.filter(pk=row.pk).update(created_at=moment)
    for day in (9, 13):
        moment = datetime(2026, 5, day, 23 if day == 9 else 0, tzinfo=UTC)
        AuditEntry.objects.filter(pk=entry(object_name="other").pk).update(created_at=moment)
    data = {"start": "2026-05-10", "end": "2026-05-12", "format": "json"}
    answer = b"".join(admin_client.post(DOWNLOAD, data).streaming_content)
    assert [row["object"] for row in json.loads(answer)] == ["first", "last"]


def test_the_last_day_of_the_calendar(admin_client):
    entry()
    data = {"start": "0001-01-01", "end": "9999-12-31", "format": "json"}
    answer = admin_client.post(DOWNLOAD, data)
    assert len(json.loads(b"".join(answer.streaming_content))) == 1


def test_an_empty_period_is_a_valid_file(admin_client):
    assert json.loads(fetch(admin_client, "json", start=9, end=8)) == []
    assert len(rows_of(fetch(admin_client, "csv", start=9, end=8))) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"start": ""},
        {"end": ""},
        {"start": "x"},
        {"start": "2026-05-13"},
        {"format": "exe"},
        {"format": ""},
    ],
)
def test_a_wrong_form_gives_no_file(admin_client, change):
    data = {"start": "2026-05-10", "end": "2026-05-12", "format": "csv"} | change
    answer = admin_client.post(DOWNLOAD, data)
    assert answer.status_code == 200 and not answer.streaming
    assert "errorlist" in answer.content.decode() and not AuditEntry.objects.exists()


def test_a_link_downloads_nothing(admin_client):
    page = admin_client.get(f"{DOWNLOAD}?start=2026-05-10&end=2026-05-12&format=csv")
    assert not page.streaming and not AuditEntry.objects.exists()


def test_many_entries_are_all_sent(admin_client):
    AuditEntry.objects.bulk_create(
        AuditEntry(action="Tag created", object_type="tag", object_name=f"n{number}")
        for number in range(2503)
    )
    names = [row["object"] for row in json.loads(fetch(admin_client, "json"))]
    assert names == [f"n{number}" for number in range(2503)]


def test_no_secret_in_the_files(admin_client):
    """Every secret of the application is entered, with its own form."""
    forms = [
        ("/ssh-profiles/new/", profile_data(private_key=KEY, passphrase=PASSPHRASE)),
        (
            "/ssh-profiles/new/",
            profile_data(name="Second", auth_type="password", password=SSH_PASSWORD),
        ),
        ("/webhooks/contacts/new/", FORM | {"headers": HEADERS, "secret": "fictional-key"}),
        (
            "/settings/internet/",
            {
                "address": "http://proxy.example.com:3128",
                "username": "bob",
                "password": "fictional-proxy-password",
            },
        ),
        (
            "/users/new/",
            {
                "username": "carol",
                "role": "viewer",
                "password1": "Fictional-user-password-1",
                "password2": "Fictional-user-password-1",
            },
        ),
    ]
    for url, data in forms:
        number = AuditEntry.objects.count()
        answer = admin_client.post(url, data)
        assert answer.status_code == 302, (url, answer.content.decode())
        assert AuditEntry.objects.count() > number, url
    today = timezone.now().date()
    data = {"name": "Tool", "role": "status", "expires_on": today + DAY}
    page = admin_client.post("/api-tokens/new/", data).content.decode()
    token = page[page.index("lcg_") :].split("<")[0].split('"')[0]
    assert len(token) > 30
    secrets = [part.strip() for part in KEY.splitlines() if "KEY" not in part and part.strip()]
    secrets += [PASSPHRASE.strip(), SSH_PASSWORD, FORM["url"], "fictional-key", token]
    secrets += [line.split(":", 1)[1].strip() for line in HEADERS.splitlines()]
    secrets += ["fictional-proxy-password", "Fictional-user-password-1"]
    secrets += list(User.objects.values_list("password", flat=True))
    for name in ("csv", "json"):
        text = fetch(admin_client, name)
        assert "carol" in text and "Second" in text  # they are in the file
        assert not [secret for secret in secrets if secret in text]


# Retention


def names():
    return sorted(AuditEntry.objects.values_list("object_name", flat=True))


def purge(ago=0):
    if ago:
        Retention.objects.update(checked_at=timezone.now() - timedelta(hours=ago))
    retention.delete_old_entries()


def test_the_worker_calls_it():
    assert retention.delete_old_entries in OFTEN


def test_nothing_is_deleted_at_first(admin_client):
    entry(4000)
    purge()
    assert names() == ["Web"]
    assert "no limit." in admin_client.get("/audit/").content.decode()


def test_the_number_is_confirmed_then_deleted(admin_client):
    entry(89, object_name="recent")
    for age in (92, 200):
        entry(age, object_name=f"old {age}")
    page = admin_client.post(RETENTION, {"days": 90}).content.decode()
    before = timezone.now().date() - 90 * DAY
    assert f"2 entries before {before} will be deleted." in page
    assert not Retention.objects.exists()
    purge()
    assert len(names()) == 3
    # Another entry became too old meanwhile: the page comes back, with its new number.
    entry(300, object_name="old 300")
    page = admin_client.post(RETENTION, {"days": 90, "seen": 2}).content.decode()
    assert "3 entries before" in page and not Retention.objects.exists()
    assert admin_client.post(RETENTION, {"days": 90, "seen": 3}).status_code == 302
    saved = AuditEntry.objects.first()
    assert saved.action == "retention of the audit log created"
    assert saved.details == {"days": 90, "entries to delete": 3, "before": f"{before}"}
    purge()
    assert names() == ["recent", "settings", "settings"]
    done = AuditEntry.objects.first()
    assert done.author_name == "" and done.action == "old entries of the audit log deleted"
    assert done.details == {"entries": 3, "before": f"{before}"}
    assert "90 days." in admin_client.get("/audit/").content.decode()


def test_once_a_day(admin_client):
    admin_client.post(RETENTION, {"days": 90})
    purge()
    entry(200, object_name="old")
    purge()
    purge(ago=23)
    assert "old" in names()
    purge(ago=25)
    assert "old" not in names()
    number = AuditEntry.objects.count()
    purge(ago=25)  # nothing to delete: nothing to write
    assert AuditEntry.objects.count() == number


def test_a_shorter_retention_does_not_wait_for_the_next_day(admin_client):
    admin_client.post(RETENTION, {"days": 365})
    purge()
    entry(200, object_name="old")
    admin_client.post(RETENTION, {"days": 100, "seen": 1})
    purge()
    assert "old" not in names()


def test_no_limit_again(admin_client):
    admin_client.post(RETENTION, {"days": 90})
    entry(200, object_name="old")
    assert admin_client.post(RETENTION, {"days": ""}).status_code == 302
    assert AuditEntry.objects.first().details == {"days": [90, "no limit"]}
    purge()
    assert "old" in names()


@pytest.mark.parametrize("days", ["89", "0", "-1", "x", "36501", "99999999999"])
def test_never_less_than_90_days(admin_client, days):
    entry(80)
    page = admin_client.post(RETENTION, {"days": days, "seen": 1}).content.decode()
    assert "errorlist" in page and not Retention.objects.exists()


def test_the_table_and_the_code_refuse_it_too(db):
    with pytest.raises(IntegrityError), transaction.atomic():
        Retention.objects.create(days=89)
    with pytest.raises(ValueError):
        retention.old_entries(89, timezone.now())


def test_the_decisions_about_the_cves_are_kept(packages, admin_client, admin_user):  # noqa: F811
    """Each entry that this module writes, with the marks: when they are made, undone, closed."""
    rows = [
        server.installations.get(component__name="other")
        for server in packages[0]
        ._meta.apps.get_model("inventory", "Server")
        .objects.filter(name__startswith="web-", release="debian:trixie")
    ]
    row = rows[0]
    cves = ["CVE-2026-0001", "CVE-2026-0002"]
    selection = exemptions.select(row, cves)
    _, is_done = exemptions.mark(admin_user, row, cves, "Not used.", selection.seen)
    assert is_done
    exemptions.undo(admin_user, Exemption.objects.first().pk)
    for one in rows:
        one.ended_at = timezone.now()
        one.save()
    exemptions.review()
    AuditEntry.objects.filter(action="user created").delete()
    kept = set(AuditEntry.objects.values_list("action", flat=True))
    assert kept == {
        "CVEs marked as not concerned",
        "mark as not concerned undone",
        "mark as not concerned ended",
    }
    entry(object_name="old")
    AuditEntry.objects.update(created_at=timezone.now() - 400 * DAY)
    admin_client.post(RETENTION, {"days": 90, "seen": 1})
    purge()
    assert "old" not in names() and Exemption.objects.count() == 2
    assert set(AuditEntry.objects.values_list("action", flat=True)) == kept | {
        "retention of the audit log created",
        "old entries of the audit log deleted",
    }


def test_every_text_about_a_mark_is_known():
    """A new entry about the marks must have the words that keep it."""
    source = Path(exemptions.__file__).read_text()
    calls = [part.split(")\n")[0] for part in source.split("record(")[1:]]
    assert calls and all(retention.DECISIONS in call for call in calls)


def test_an_error_of_the_purge_deletes_nothing(admin_client, monkeypatch):
    admin_client.post(RETENTION, {"days": 90})
    entry(200, object_name="old")

    def fail(*args, **kwargs):
        raise RuntimeError

    monkeypatch.setattr(retention, "record", fail)
    with pytest.raises(RuntimeError):
        purge()
    assert "old" in names()


def test_deleted_objects_do_not_matter(admin_client, admin_user):
    record(admin_user, "Tag created", Tag.objects.create(name="Web"))
    Component.objects.all().delete()
    Tag.objects.all().delete()
    assert "Web" in fetch(admin_client, "csv")


def test_the_marks_that_disappear_with_their_component(packages, admin_client):  # noqa: F811
    """Without this entry, what is left after the retention would say that the mark is active."""
    server = Server.objects.get(name="web-1")
    mark(server, "other", "CVE-2026-0001")
    component = server.installations.get(component__name="other").component
    url = f"/components/{component.pk}/delete/"
    assert "marks &quot;not concerned&quot;" in admin_client.get(url).content.decode()
    admin_client.post(url)
    AuditEntry.objects.update(created_at=timezone.now() - 200 * DAY)
    retention.old_entries(90, timezone.now()).delete()
    each, entry = AuditEntry.objects.filter(action__contains="deleted")
    assert entry.object_name == each.object_name == "other" and entry.author_name
    assert entry.details == {"active": 1, "ended": 0, "CVEs": "CVE-2026-0001"}
    assert (each.details["state"], each.details["CVEs"]) == ("Active", "CVE-2026-0001")


def test_a_huge_number_in_the_confirmation(admin_client):
    data = {"days": "90", "seen": "9" * 5000}
    assert admin_client.post(RETENTION, data).status_code in (200, 302)


@pytest.mark.django_db(transaction=True)
def test_two_admins_choose_the_first_retention(admin):
    both = Barrier(2)

    def choose(days):
        try:
            form = RetentionForm({"days": days}, instance=retention.current())
            assert form.is_valid()
            both.wait(5)
            return retention.save(admin, form, None)
        finally:
            connection.close()

    with ThreadPoolExecutor(2) as pool:
        assert list(pool.map(choose, (90, 100))) == [None, None]
    assert Retention.objects.count() == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("days", ["", "120"])
def test_an_admin_changes_his_mind_during_the_deletion(admin, admin_client, monkeypatch, days):
    """The change waits for the end of the deletion: neither of them fails."""
    for _ in range(5):
        entry()
    AuditEntry.objects.update(created_at=timezone.now() - 200 * DAY)
    Retention.objects.create(days=90)
    started, own = Event(), retention.old_entries

    def slow(*args):
        started.set()
        time.sleep(0.5)
        return own(*args)

    def work():
        try:
            retention.delete_old_entries()
        finally:
            connection.close()

    monkeypatch.setattr(retention, "old_entries", slow)
    with ThreadPoolExecutor(1) as pool:
        worker = pool.submit(work)
        assert started.wait(5)
        assert admin_client.post(RETENTION, {"days": days}).status_code == 302
        worker.result()
    assert Retention.objects.get().days == (int(days) if days else None)
    actions = list(AuditEntry.objects.values_list("action", flat=True))
    assert actions == [
        "retention of the audit log updated",
        "old entries of the audit log deleted",
    ]


@pytest.mark.django_db(transaction=True)
def test_the_worker_does_not_wait_for_an_admin():
    Retention.objects.create(days=90)
    entry()
    AuditEntry.objects.update(created_at=timezone.now() - 200 * DAY)
    ready, end = Event(), Event()

    def hold():
        try:
            with transaction.atomic(), connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_xact_lock(%s, 0)", [retention.LOCK])
                ready.set()
                end.wait(5)
        finally:
            connection.close()

    with ThreadPoolExecutor(1) as pool:
        other = pool.submit(hold)
        assert ready.wait(5)
        retention.delete_old_entries()
        assert AuditEntry.objects.count() == 1
        end.set()
        other.result()
    retention.delete_old_entries()
    assert AuditEntry.objects.get().action == "old entries of the audit log deleted"


def test_a_component_is_locked_before_its_marks_are_read(admin):
    """A mark added meanwhile would disappear without its entry."""
    component = Component.objects.create(name="Fictional")
    with CaptureQueriesContext(connection) as queries:
        delete(admin, component)
    texts = [query["sql"] for query in queries]
    lock = next(n for n, sql in enumerate(texts) if "FOR UPDATE" in sql)
    assert "catalog_component" in texts[lock]
    assert lock < next(n for n, sql in enumerate(texts) if "exemptions_exemption" in sql)


def test_the_limit_is_a_whole_day():
    moment = datetime(2026, 6, 10, 15, 30, tzinfo=UTC)
    assert retention.limit(90, moment) == datetime(2026, 3, 12, tzinfo=UTC)


@pytest.mark.parametrize("start", ["\t", "\r", "\n"])
def test_a_text_that_starts_with_a_separator(start):
    assert without_formula(f"{start}text") == f"'{start}text"
    assert without_formula("a\r=1") == "a\r'=1"
