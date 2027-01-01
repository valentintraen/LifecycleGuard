"""Complete import, then updates. The site is fictional, and so is the date."""

from datetime import UTC, datetime, timedelta
from importlib import import_module

import pytest
from django.apps import apps
from django.utils import timezone

from audit.models import AuditEntry
from config_store.internet import InternetError, NotFound
from jobs.models import Job, Schedule
from jobs.schedules import run_due
from jobs.services import call_all, enqueue_alone, mark_interrupted, run_next
from nvd import feed, importer, rules, services
from nvd.models import File, State, Vulnerability

from .nvd_files import FULL, cve, meta, packed, text

CATCH_UP = "This version reads more in the files. The complete files are checked again first."
pytestmark = pytest.mark.django_db
FULL_JOB, UPDATE = Job.Type.NVD_FULL, Job.Type.NVD_UPDATE
YEARS = ["2024", "2025", "2026"]


class Site:
    """Files by name. A name without file answers 404; an exception is raised instead."""

    def __init__(self):
        self.files, self.metas, self.asked = {}, {}, []

    def publish(self, name, *cves, at="2026-12-27T03:00:00-05:00", **header):
        body = text(*cves, **header)
        self.files[name], self.metas[name] = packed(body), meta(body, published=at)

    def answer(self, known, path):
        name, extension = path.removeprefix("/feeds/json/cve/2.0/nvdcve-2.0-").split(".", 1)
        self.asked.append((name, extension))
        answer = known.get(name, NotFound("The site answered with the status 404."))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def download(self, host, path, proxy, **limits):
        assert host == "nvd.nist.gov"
        return self.answer(self.metas, path)

    def save(self, host, path, proxy, file, **limits):
        file.write(self.answer(self.files, path))


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = datetime(2026, 12, 27, 12, tzinfo=UTC)

    monkeypatch.setattr(timezone, "now", lambda: Clock.now)
    return Clock


@pytest.fixture
def site(monkeypatch, clock):
    monkeypatch.setattr(rules, "FIRST_YEAR", 2024)
    site = Site()
    monkeypatch.setattr(importer, "download", site.download)
    monkeypatch.setattr(importer, "save", site.save)
    for name in YEARS:
        site.publish(name, cve(f"CVE-{name}-0001"), cve(f"CVE-{name}-0002"))
    site.publish("modified", cve("CVE-2026-0003"), at="2026-12-27T06:00:00-05:00")
    return site


def work():
    """The worker, until the queue is empty."""
    while run_next():
        pass


def result(type_=UPDATE):
    job = Job.objects.filter(type=type_).first()
    return job.status, job.message


@pytest.fixture
def imported(site, admin):
    assert services.request_full(admin)
    work()
    assert result()[0] == "done"
    site.asked.clear()
    return site


def show(client, user):
    client.force_login(user)  # the date changes: the session may be over
    return client.get("/cves/nvd/")


def update():
    assert enqueue_alone(None, UPDATE)
    work()
    return result()


# First complete import


def test_nothing_is_downloaded_before_the_confirmation(site):
    call_all([services.advance, run_due])
    for type_ in (FULL_JOB, UPDATE):
        enqueue_alone(None, type_)
        work()
        assert result(type_)[0] == "failed" and "confirmed" in result(type_)[1]
    assert site.asked == [] and not Vulnerability.objects.exists()


def test_complete_import_then_the_last_changes(site, admin):
    assert services.request_full(admin)
    assert not services.request_full(admin)  # already in progress
    work()
    asked = [name for name, kind in site.asked if kind == "meta"]
    assert asked == ["2026", "2025", "2024", "modified"]
    assert Vulnerability.objects.count() == 7
    assert Job.objects.filter(type=FULL_JOB, status="done").count() == 3
    state = State.objects.get()
    assert not state.is_active
    assert state.covered_until == datetime(2026, 12, 27, 11, tzinfo=UTC)
    entry = AuditEntry.objects.get()  # one for the request, none for the worker
    assert (entry.action, entry.author) == ("NVD complete import requested", admin)


def test_schedule_waits_for_the_end_of_the_import(site, admin_client, admin):
    url = f"/schedules/{UPDATE}/edit/"
    data = {"is_enabled": "on", "hours": "2", "time_zone": "UTC"}
    assert b"must be confirmed first" in admin_client.post(url, data).content
    services.request_full(admin)
    assert run_next()  # 1 file of 3
    assert b"must be finished first" in admin_client.post(url, data).content
    assert b"1 of 3 files" in show(admin_client, admin).content
    assert not Schedule.objects.filter(is_enabled=True).exists()
    work()
    assert admin_client.post(url, data).status_code == 302
    assert Schedule.objects.get().is_enabled


def test_failure_of_a_year_does_not_stop_the_others(site, admin, admin_client):
    good, site.metas["2025"] = site.metas["2025"], InternetError("The site did not answer.")
    services.request_full(admin)
    work()
    assert services.missing_years() == ["2025"] and services.blocked()
    assert State.objects.get().covered_until is None
    assert not Job.objects.filter(type=UPDATE).exists()
    page = show(admin_client, admin).content.decode()
    assert "Files that failed: 2025" in page and "Years without data: 2025" in page
    # Then only the missing file is asked for.
    site.metas["2025"] = good
    site.asked.clear()
    admin_client.post("/cves/nvd/import/")
    work()
    assert [name for name, _ in site.asked] == ["2025", "2025", "modified", "modified"]
    assert not services.blocked() and services.missing_years() == []


def test_stopped_worker_continues_with_the_same_file(site, admin, clock, monkeypatch):
    services.request_full(admin)

    def stop(*args, **values):
        raise SystemExit

    with monkeypatch.context() as patch:
        patch.setattr(importer, "_save_file", stop)  # the file was read, and not saved yet
        with pytest.raises(SystemExit):
            run_next()
    assert not Vulnerability.objects.exists() and not File.objects.get().imported_at
    services.advance()
    assert not run_next()  # the job still looks alive
    clock.now += timedelta(minutes=6)
    assert mark_interrupted() == 1
    services.advance()
    work()
    assert Vulnerability.objects.count() == 7 and not services.blocked()


def test_file_that_always_stops_the_worker_is_not_tried_forever(site, admin, clock):
    services.request_full(admin)
    for _ in range(services.MAX_TRIES):
        services.start_try("2026")
    work()
    assert File.objects.get(name="2026").failure == "Interrupted several times."
    assert State.objects.get().covered_until is None and services.missing_years() == ["2026"]


def test_result_of_an_interrupted_job_is_not_saved(site, admin, monkeypatch):
    services.request_full(admin)
    check = feed.check

    def late(*args):
        Job.objects.update(status="interrupted")
        check(*args)

    monkeypatch.setattr(feed, "check", late)
    run_next()
    assert not Vulnerability.objects.exists() and not File.objects.get().imported_at


# A file


def test_damaged_file(site, admin):
    site.files["2026"] = packed(text(cve("CVE-2026-0009")))
    services.request_full(admin)
    work()
    file = File.objects.get(name="2026")
    assert "SHA-256" in file.failure and not file.imported_at
    assert not Vulnerability.objects.filter(cve__startswith="CVE-2026").exists()


def test_file_replaced_during_the_download(site, admin, monkeypatch):
    site.publish("2026", cve("CVE-2026-0007"), at="2026-12-26T03:00:00-05:00")
    former = site.metas["2026"]
    site.publish("2026", cve("CVE-2026-0008"))
    latest = site.metas["2026"]
    download, answers = site.download, [former, latest, latest]

    def changing(host, path, *args, **limits):
        return answers.pop(0) if "2026" in path else download(host, path, *args, **limits)

    monkeypatch.setattr(importer, "download", changing)
    services.request_full(admin)
    work()
    assert Vulnerability.objects.filter(pk="CVE-2026-0008").exists() and not services.blocked()


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda site: site.publish("2026", cve("CVE-2025-0001")), "another year"),
        (lambda site: site.publish("2026", cve("CVE-2026-0001"), total=5), "number of CVEs"),
        (lambda site: site.publish("2026"), "could not be read"),
        (lambda site: site.publish("2026", cve("CVE-2026-0001", metrics=[])), "could not be read"),
        (lambda site: site.metas.update({"2026": b"<html>"}), "expected format"),
    ],
)
def test_wrong_file_saves_nothing(site, admin, change, message):
    change(site)
    services.request_full(admin)
    work()
    assert message in File.objects.get(name="2026").failure
    assert not Vulnerability.objects.filter(cve__startswith="CVE-2026").exists()


def test_much_smaller_or_older_file_is_refused(imported, admin, clock):
    many = [cve(f"CVE-2026-{n:04}") for n in range(1, 11)]
    imported.publish("2026", *many, at="2026-12-28T03:00:00Z")
    clock.now += timedelta(minutes=1)
    services.request_full(admin)
    work()
    imported.publish("2026", *many[:4], at="2026-12-28T04:00:00Z")
    imported.publish("2025", cve("CVE-2025-0001"), at="2026-12-01T03:00:00Z")
    clock.now += timedelta(minutes=1)
    services.request_full(admin)
    work()
    assert "much smaller" in File.objects.get(name="2026").failure
    assert "older" in File.objects.get(name="2025").failure
    assert services.missing_years() == [] and Vulnerability.objects.count() == 14


def test_lack_of_disk(site, admin, monkeypatch):
    usage = type("Usage", (), {"free": 2_900_000_000})
    monkeypatch.setattr(importer.shutil, "disk_usage", lambda path: usage)
    services.request_full(admin)
    work()
    assert "2.9 GB free, and 3.0 GB are needed" in File.objects.get(name="2026").failure
    assert ("2026", "json.gz") not in site.asked and not Vulnerability.objects.exists()


def test_disk_of_the_database_is_full(site, admin, monkeypatch):
    class DiskFull(Exception):
        sqlstate = "53100"

    def fail(*args):
        raise importer.OperationalError("details") from DiskFull()

    monkeypatch.setattr(importer, "_save_batch", fail)
    services.request_full(admin)
    work()
    assert File.objects.get(name="2026").failure == "The disk of the database is full."


def test_unchanged_files_are_not_downloaded_again(imported, admin):
    services.request_full(admin)
    work()
    assert {kind for _, kind in imported.asked} == {"meta"}
    assert not services.blocked()


def test_an_unreadable_score_does_not_hide_an_exploited_cve(imported, clock):
    """The date is read apart. Once known, it stays, even if it cannot be read any more."""
    broken = {"metrics": {"cvssMetricV31": [{"source": "x"}]}}
    many = [cve(f"CVE-2026-{number}") for number in range(1000, 1400)]
    changes = [
        ({"cisaExploitAdd": "2026-12-20"}, True),
        (broken, True),
        (broken | {"cisaExploitAdd": 1}, True),
        ({}, False),  # readable, and no more in the list
        (broken, None),
        (broken | {"cisaExploitAdd": "2026-12-20"}, True),
        ({"cisaExploitAdd": "2026-12-20"}, True),
    ]
    for hour, (fields, expected) in enumerate(changes, start=10):
        clock.now = datetime(2026, 12, 28, hour, tzinfo=UTC)
        modified = f"2026-12-28T{hour}:00:00.000"
        row = cve("CVE-2026-0003", modified=modified, **fields)
        imported.publish("modified", row, *many, at=f"2026-12-28T{hour}:00:00+00:00")
        assert update()[0] == "done"
        row = Vulnerability.objects.get(cve="CVE-2026-0003")
        assert (row.content is None) == ("metrics" in fields)
        found = services.exploited(["CVE-2026-0003"]).get("CVE-2026-0003")
        assert found is expected, hour


def test_an_attack_on_a_cve_that_was_already_unreadable(imported, clock):
    """Saved by a former version: the same description, that this version reads apart."""
    broken = {"metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": "wrong"}}]}}
    row = cve("CVE-2026-0077", **broken, cisaExploitAdd="2026-12-20")
    many = [cve(f"CVE-2026-1{number:03}") for number in range(200)]
    imported.publish("modified", row, *many, at="2026-12-28T10:00:00+00:00")
    clock.now = datetime(2026, 12, 28, 10, tzinfo=UTC)
    assert update()[0] == "done"
    Vulnerability.objects.filter(cve="CVE-2026-0077").update(is_exploited_apart=False)
    assert services.exploited(["CVE-2026-0077"]) == {}
    imported.publish("modified", row, *many[:-1], at="2026-12-28T11:00:00+00:00")
    clock.now = datetime(2026, 12, 28, 11, tzinfo=UTC)
    assert update()[0] == "done"
    assert services.exploited(["CVE-2026-0077"]) == {"CVE-2026-0077": True}
    # And the update of the application asks for these files again, and for no other one.
    File.objects.filter(name="2026").update(unreadable=1)
    before = set(File.objects.filter(content_version=feed.CONTENT).values_list("name", flat=True))
    import_module("nvd.migrations.0004_read_unreadable_again").forget(apps, None)
    after = set(File.objects.filter(content_version=feed.CONTENT).values_list("name", flat=True))
    assert before - after >= {"2026"} and services.must_read_again()
    assert not File.objects.filter(unreadable=0).exclude(content_version=feed.CONTENT).exists()


def test_files_are_read_again_when_the_application_keeps_more(imported, clock, monkeypatch):
    """Once, and even when the site did not change them."""
    before = Vulnerability.objects.get(pk="CVE-2026-0001")
    Vulnerability.objects.update(content={"former": True})
    monkeypatch.setattr(feed, "CONTENT", feed.CONTENT + 1)
    monkeypatch.setattr(services, "CONTENT", feed.CONTENT)
    assert services.must_read_again()
    clock.now += timedelta(hours=1)
    assert update()[0] == "done"  # after the complete files
    assert Job.objects.get(type=UPDATE, status="failed").message == CATCH_UP
    assert not services.must_read_again() and not services.blocked()
    assert Vulnerability.objects.get(pk="CVE-2026-0001").content == before.content
    imported.asked.clear()
    assert update()[0] == "done"
    assert ("2026", "json.gz") not in imported.asked


# Updates


def test_only_a_more_recent_description_replaces_a_cve(imported):
    imported.publish(
        "modified",
        cve("CVE-2026-0001", "Modified", "2026-12-02T10:00:00.000", **FULL),
        cve("CVE-2026-0002", "Received", "2026-11-02T10:00:00.000"),
        at="2026-12-27T08:00:00-05:00",
    )
    assert update() == ("done", "modified: 2 CVEs read, 1 new or changed.")
    assert Vulnerability.objects.get(pk="CVE-2026-0001").content["scores"][0]["score"] == 9.8
    assert Vulnerability.objects.get(pk="CVE-2026-0002").status == "Analyzed"
    assert update() == ("done", "modified: no change since the last import.")


def test_rejected_cve_keeps_its_reason(imported, admin_client, admin):
    reason = "Rejected reason: This CVE ID was unused by the CNA."
    rejected = cve("CVE-2026-0001", "Rejected", "2026-12-27T10:00:00.000")
    rejected["descriptions"] = [{"lang": "en", "value": reason}]
    imported.publish("modified", rejected, at="2026-12-27T08:00:00-05:00")
    assert update()[0] == "done"
    row = Vulnerability.objects.get(pk="CVE-2026-0001")
    assert (row.status, row.rejection_reason) == ("Rejected", reason)
    assert Vulnerability.objects.get(pk="CVE-2026-0002").rejection_reason == ""
    assert b"including 1 rejected" in show(admin_client, admin).content


def test_cves_that_could_not_be_read_are_counted(imported, admin_client, admin, monkeypatch):
    monkeypatch.setattr(feed, "MAX_UNREADABLE", 1)
    assert b"could not be read" not in show(admin_client, admin).content
    broken = {"modified": "2026-12-27T10:00:00.000", "metrics": []}
    # One that is already known, and a new one.
    imported.publish(
        "modified",
        cve("CVE-2026-0001", **broken),
        cve("CVE-2026-0900", **broken),
        at="2026-12-27T08:00:00-05:00",
    )
    assert update()[0] == "done"
    assert b"and 2 whose content could not be read" in show(admin_client, admin).content
    # A rejected one is not counted twice: its content is never used.
    broken["modified"] = "2026-12-27T11:00:00.000"
    imported.publish(
        "modified", cve("CVE-2026-0001", "Rejected", **broken), at="2026-12-27T09:00:00-05:00"
    )
    assert update()[0] == "done"
    page = show(admin_client, admin).content
    assert b"including 1 rejected by the NVD and 1 whose content could not be read" in page


def test_failed_update_keeps_everything(imported, admin_client, admin):
    before = State.objects.get().covered_until
    imported.metas["modified"] = InternetError("The site did not answer in time.")
    assert update()[0] == "failed"
    assert State.objects.get().covered_until == before and Vulnerability.objects.count() == 7
    assert b"did not answer in time" in show(admin_client, admin).content


def test_update_after_more_than_a_week(imported, clock, admin_client, admin):
    """The last changes alone would lose those made in between."""
    clock.now = datetime(2027, 1, 5, 12, tzinfo=UTC)
    imported.publish("modified", cve("CVE-2027-0001"), at="2027-01-05T06:00:00-05:00")
    changed = [cve("CVE-2026-0001"), cve("CVE-2026-0004")]
    imported.publish("2026", *changed, at="2027-01-05T03:00:00-05:00")
    enqueue_alone(None, UPDATE)
    assert run_next()
    assert result()[0] == "failed" and "More than 7 days" in result()[1]
    assert not Vulnerability.objects.filter(pk="CVE-2027-0001").exists()
    assert b"More than 7 days passed" in show(admin_client, admin).content
    work()  # without a new confirmation
    assert Vulnerability.objects.filter(pk__in=["CVE-2026-0004", "CVE-2027-0001"]).count() == 2
    assert State.objects.get().covered_until == datetime(2027, 1, 5, 11, tzinfo=UTC)


def test_catch_up_that_fails_is_tried_again_by_the_next_update(imported, clock):
    clock.now = datetime(2027, 1, 5, 12, tzinfo=UTC)
    imported.publish("modified", cve("CVE-2027-0001"), at="2027-01-05T06:00:00-05:00")
    good, imported.metas["2025"] = imported.metas["2025"], InternetError("No answer.")
    update()
    assert not State.objects.get().is_active
    assert State.objects.get().covered_until == datetime(2026, 12, 27, 11, tzinfo=UTC)
    imported.metas["2025"] = good
    clock.now += timedelta(hours=2)
    update()
    assert State.objects.get().covered_until == datetime(2027, 1, 5, 11, tzinfo=UTC)


# A new year


def test_first_import_on_the_first_of_january(site, admin, admin_client, clock):
    clock.now = datetime(2027, 1, 1, 0, 0, 1, tzinfo=UTC)
    services.request_full(admin)
    work()
    assert not services.blocked() and services.missing_years() == []
    assert "not published yet" in Job.objects.filter(type=FULL_JOB).last().message
    page = show(admin_client, admin).content.decode()
    assert "2027: the NVD does not publish this file yet. The other years are used" in page
    assert "Failed" not in page


def test_new_year_during_the_updates(imported, clock, admin_client, admin):
    clock.now = datetime(2026, 12, 31, 23, 59, tzinfo=UTC)
    update()
    assert "2027" not in {name for name, _ in imported.asked}
    clock.now = datetime(2027, 1, 1, 1, 59, tzinfo=UTC)
    status, message = update()
    assert status == "done" and "2027: not published yet" in message
    assert services.missing_years() == [] and not services.blocked()
    # Then the file is published, without any change of the application.
    imported.publish("2027", cve("CVE-2027-0001"), at="2027-01-02T03:00:00-05:00")
    clock.now = datetime(2027, 1, 2, 12, tzinfo=UTC)
    status, message = update()
    assert status == "done" and "2027: 1 CVEs read" in message
    assert Vulnerability.objects.filter(pk="CVE-2027-0001").exists()
    page = show(admin_client, admin).content.decode()
    assert "not published yet" not in page and "publish this file yet" not in page


def test_year_still_absent_in_february(imported, clock, admin_client, admin):
    clock.now = datetime(2027, 1, 30, 12, tzinfo=UTC)
    State.objects.update(covered_until=clock.now)
    update()
    clock.now = datetime(2027, 2, 1, 12, tzinfo=UTC)
    State.objects.update(covered_until=clock.now)
    status, message = update()
    assert "2027" in message and services.missing_years() == ["2027"]
    page = show(admin_client, admin).content.decode()
    assert "Years without data: 2027" in page and "no component can be said" in page
    # It is still looked for.
    imported.publish("2027", cve("CVE-2027-0001"), at="2027-02-01T03:00:00-05:00")
    update()
    assert services.missing_years() == []


# Pages


def test_the_people_who_can_confirm_are_told(client, make_user, site):
    for role, is_told in (("viewer", False), ("manager", False), ("admin", True)):
        client.force_login(make_user(f"a-{role}", role))
        assert (b"Waiting for your confirmation" in client.get("/").content) == is_told
    page = client.get("/cves/nvd/import/").content.decode()
    assert "3 files" in page and "3 GB of free disk" in page and not State.objects.exists()
    client.post("/cves/nvd/import/")
    assert b"Waiting for your confirmation" not in client.get("/").content


def test_text_of_the_site_is_never_displayed(site, admin, admin_client):
    site.metas["2026"] = b"lastModifiedDate:<script>\n"
    services.request_full(admin)
    work()
    assert b"<script" not in show(admin_client, admin).content
