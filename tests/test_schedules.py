from datetime import UTC, datetime, time, timedelta

import pytest
from django.utils import timezone

from accounts.models import User
from audit.models import AuditEntry
from inventory.models import Server, Tag
from jobs import schedules
from jobs.models import Job, Schedule
from jobs.times import first_run, following_run, zones

pytestmark = pytest.mark.django_db
EOL = Job.Type.EOL_IMPORT
URL = f"/schedules/{EOL}/"


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = datetime(2026, 12, 27, 12, tzinfo=UTC)

        def advance(self, **delta):
            Clock.now += timedelta(**delta)
            schedules.run_due()

    monkeypatch.setattr(timezone, "now", lambda: Clock.now)
    return Clock()


def edit(client, **data):
    client.force_login(User.objects.get())  # the date changes: the session may be over
    return client.post(URL + "edit/", {"time_zone": "UTC"} | data)


def changes_of_schedule():
    return AuditEntry.objects.filter(object_type="schedule").first().details


def finish():
    Job.objects.update(status="done")


def number():
    return Job.objects.filter(type=EOL).count()


def test_nothing_runs_by_default(clock, admin_client):
    page = admin_client.get("/schedules/").content.decode()
    assert page.count("Disabled") == 7 and "Enabled" not in page
    clock.advance(days=30)
    assert not Job.objects.exists()


def test_enable_change_and_disable(clock, admin_client):
    assert edit(admin_client, is_enabled="on", hours="24").status_code == 302
    clock.advance(seconds=1)
    assert number() == 1  # at once, then every day
    finish()
    clock.advance(hours=23)
    assert number() == 1
    clock.advance(hours=1)
    assert number() == 2
    finish()
    edit(admin_client, is_enabled="on", hours="6")
    clock.advance(hours=6)
    assert number() == 3
    finish()
    edit(admin_client, hours="6")
    clock.advance(days=9)
    assert number() == 3 and Schedule.objects.get().next_run_at is None
    actions = list(
        AuditEntry.objects.filter(object_type="schedule")
        .order_by("pk")
        .values_list("action", "details")
    )
    assert [action for action, _ in actions] == ["schedule updated"] * 3
    assert actions[1][1] == {"hours": [24, 6]} and actions[2][1] == {"enabled": [True, False]}


def test_runs_missed_while_the_worker_was_stopped(clock, admin_client):
    edit(admin_client, is_enabled="on", hours="6")
    clock.advance(days=5)
    assert number() == 1
    finish()
    clock.advance(minutes=1)
    assert number() == 1


def test_never_twice_at_the_same_time(clock, admin_client):
    edit(admin_client, is_enabled="on", hours="6")
    admin_client.post(URL + "run/")
    clock.advance(hours=6)
    assert number() == 1
    response = admin_client.post(URL + "run/", follow=True)
    assert b"already queued or running" in response.content


def test_run_now_while_disabled(clock, admin_client):
    admin_client.post(URL + "run/")
    assert number() == 1 and not Schedule.objects.get().is_enabled


@pytest.mark.parametrize("hours", ["1", "2", "0", "-6", "7", "x", ""])
def test_wrong_frequency_is_refused(clock, admin_client, hours):
    assert edit(admin_client, is_enabled="on", hours=hours).status_code == 200
    assert not Schedule.objects.get().is_enabled


@pytest.mark.parametrize("name", ["nvd_compare", "nvd_full", "other"])
def test_only_the_listed_tasks(admin_client, name):
    assert admin_client.get(f"/schedules/{name}/edit/").status_code == 404
    assert admin_client.post(f"/schedules/{name}/run/").status_code == 404


def test_only_an_admin_sees_the_schedules(clock, client, admin_client, make_user):
    page = admin_client.get("/schedules/").content.decode()
    assert f"{URL}edit/" in page and f"{URL}run/" in page
    client.force_login(make_user("bob", "manager"))
    assert client.get("/schedules/").status_code == 403
    for action in ("edit/", "run/"):
        assert client.post(URL + action, {"is_enabled": "on", "hours": "24"}).status_code == 403
    assert not Schedule.objects.filter(is_enabled=True).exists() and number() == 0


def test_frequency_of_the_nvd(admin_client):
    page = admin_client.get(f"/schedules/{Job.Type.NVD_UPDATE}/edit/").content.decode()
    assert "Every 2 hours" in page and "Every hour" not in page


# Time of a run


def moment(text):
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


@pytest.mark.parametrize(
    ("start", "days", "expected"),
    [
        # The clocks go forward: 02:30 does not exist on 2027-03-28, and becomes 03:30.
        (
            "2027-03-26T12:00",
            1,
            ["2027-03-27T01:30", "2027-03-28T01:30", "2027-03-29T00:30", "2027-03-30T00:30"],
        ),
        # They go back: there are two 02:30 on 2027-10-31, and the first one counts.
        (
            "2027-10-29T12:00",
            1,
            ["2027-10-30T00:30", "2027-10-31T00:30", "2027-11-01T01:30", "2027-11-02T01:30"],
        ),
        ("2027-03-26T12:00", 2, ["2027-03-27T01:30", "2027-03-29T00:30", "2027-03-31T00:30"]),
        ("2027-10-29T12:00", 7, ["2027-10-30T00:30", "2027-11-06T01:30"]),
    ],
)
def test_change_of_the_clocks(start, days, expected):
    at, zone = time(2, 30), "Europe/Paris"
    found = [first_run(moment(start), at, zone)]
    while len(found) < len(expected):
        run = found[-1] + timedelta(seconds=14)  # the worker looks every 15 seconds
        found.append(following_run(found[-1], run, days, at, zone))
    assert found == [moment(text) for text in expected]


@pytest.mark.parametrize("zone", ["Europe/Paris", "America/New_York", "Australia/Lord_Howe", "UTC"])
@pytest.mark.parametrize("at", [time(0, 0), time(1, 30), time(2, 0), time(2, 30), time(23, 59)])
def test_one_run_each_day_of_a_year(zone, at):
    from zoneinfo import ZoneInfo

    planned, days = first_run(moment("2027-01-01T12:00"), at, zone), []
    for _ in range(365):
        days.append(planned.astimezone(ZoneInfo(zone)).date())
        planned = following_run(planned, planned + timedelta(seconds=10), 1, at, zone)
    assert days == [days[0] + timedelta(days=number) for number in range(365)]


def test_runs_missed_at_a_chosen_time():
    planned, at = moment("2027-01-10T02:30"), time(2, 30)
    assert following_run(planned, moment("2027-01-15T10:00"), 1, at, "UTC") == moment(
        "2027-01-16T02:30"
    )
    assert following_run(planned, moment("2027-01-15T01:00"), 1, at, "UTC") == moment(
        "2027-01-15T02:30"
    )
    # Every 2 days: the same days as before.
    assert following_run(planned, moment("2027-01-13T10:00"), 2, at, "UTC") == moment(
        "2027-01-14T02:30"
    )


def test_the_day_is_the_one_of_the_zone():
    """00:30 in Paris is still the day before for UTC."""
    planned = moment("2027-01-09T23:30")
    expected = moment("2027-01-11T23:30")
    for now in ("2027-01-09T23:31", "2027-01-10T22:00", "2027-01-11T10:00"):
        assert following_run(planned, moment(now), 2, time(0, 30), "Europe/Paris") == expected
    # Never the same one, even if the clock of the worker is late.
    assert following_run(planned, moment("2027-01-09T23:29"), 2, time(0, 30), "Europe/Paris") == (
        expected
    )


def test_a_time_that_has_just_passed():
    now = moment("2027-01-10T02:30")
    assert first_run(now, time(2, 30), "UTC") == moment("2027-01-11T02:30")
    assert first_run(now, time(2, 31), "UTC") == moment("2027-01-10T02:31")


def test_time_zones():
    assert zones()[0] == "UTC" and {"Europe/Paris", "America/New_York"} <= set(zones())


def test_run_at_a_chosen_time(clock, admin_client):
    data = {"is_enabled": "on", "hours": "24", "at": "02:30", "time_zone": "Europe/Paris"}
    assert edit(admin_client, **data).status_code == 302
    clock.advance(hours=13, minutes=29)
    assert not number()  # 02:29 in Paris: not at once
    clock.advance(minutes=1)
    assert number() == 1
    finish()
    clock.advance(hours=23, minutes=59)
    assert number() == 1
    clock.advance(minutes=1)
    assert number() == 2
    admin_client.force_login(User.objects.get())
    page = admin_client.get("/schedules/").content.decode()
    assert "Every day at 02:30" in page and "Europe/Paris" in page
    assert changes_of_schedule()["time"] == ["", "02:30 Europe/Paris"]


@pytest.mark.parametrize(
    "data",
    [
        {"hours": "6", "at": "02:30"},
        {"hours": "24", "at": "25:00"},
        {"hours": "24", "at": "02:30", "time_zone": "Mars/Base"},
        {"hours": "24", "time_zone": ""},
    ],
)
def test_wrong_time_is_refused(clock, admin_client, data):
    assert edit(admin_client, is_enabled="on", **data).status_code == 200
    assert not Schedule.objects.get().is_enabled


def test_a_schedule_that_fails_does_not_stop_the_others(clock, monkeypatch, caplog):
    for kind in (EOL, Job.Type.EPSS_IMPORT):
        Schedule.objects.create(type=kind, is_enabled=True, hours=24, next_run_at=clock.now)
    known, blocked = schedules.enqueue_alone, []

    def request(author, kind):
        if kind == EOL and not blocked:
            raise RuntimeError
        return known(author, kind)

    monkeypatch.setattr(schedules, "enqueue_alone", request)
    clock.advance(seconds=1)
    assert list(Job.objects.values_list("type", flat=True)) == [Job.Type.EPSS_IMPORT]
    blocked.append(True)
    clock.advance(seconds=15)
    assert number() == 1


# Collections

COLLECT = "/schedules/collect/"


@pytest.fixture
def servers(db):
    web, test = Tag.objects.create(name="Web"), Tag.objects.create(name="Test")
    for name, tags in (("web-1", [web, test]), ("web-2", [web]), ("db-1", []), ("off", [web])):
        server = Server.objects.create(name=name, address="192.0.2.1", is_suspended=name == "off")
        server.tags.set(tags)
    return web, test


def plan(client, **data):
    client.force_login(User.objects.get())
    data = {"is_enabled": "on", "hours": "24", "time_zone": "UTC", "scope": "all"} | data
    return client.post(COLLECT + "edit/", data)


def collected():
    names = Job.objects.filter(type="collect", status="queued").values_list(
        "server__name", flat=True
    )
    return sorted(names)


def test_collections_of_every_server(clock, servers, admin_client):
    assert plan(admin_client).status_code == 302
    clock.advance(seconds=1)
    assert collected() == ["db-1", "web-1", "web-2"]  # never the suspended one
    assert not Job.objects.exclude(requested_by=None).exists()
    assert not AuditEntry.objects.filter(action__contains="collection").exists()
    clock.advance(hours=24)
    assert Job.objects.count() == 3  # those that are still queued count
    finish()
    clock.advance(hours=24)
    assert collected() == ["db-1", "web-1", "web-2"]


def test_collections_of_some_tags(clock, servers, admin_client):
    web, test = servers
    assert plan(admin_client, scope="tags", tags=[web.pk, test.pk]).status_code == 302
    clock.advance(seconds=1)
    assert collected() == ["web-1", "web-2"]  # web-1 once
    page = " ".join(admin_client.get("/schedules/").content.decode().split())
    assert ">Test</a>" in page and ">Web</a>" in page and ": 2 servers" in page
    assert changes_of_schedule()["tags"] == ["", "Test, Web"]


def test_deleted_tags_never_extend_the_collections(clock, servers, admin_client):
    web, _ = servers
    plan(admin_client, scope="tags", tags=[web.pk])
    web.delete()
    clock.advance(seconds=1)
    assert collected() == []
    assert "Its tags were deleted: nothing is collected" in (
        admin_client.get("/schedules/").content.decode()
    )
    response = admin_client.post(COLLECT + "run/", follow=True)
    assert "no server to contact" in response.content.decode()
    # Another change does not extend it either.
    assert plan(admin_client, scope="tags", hours="48").status_code == 200
    assert Schedule.objects.get().is_limited


def test_a_schedule_without_tags_can_be_disabled(clock, servers, admin_client):
    plan(admin_client, scope="tags", tags=[servers[0].pk])
    servers[0].delete()
    assert plan(admin_client, scope="tags", is_enabled="").status_code == 302
    schedule = Schedule.objects.get()
    assert schedule.is_limited and not schedule.is_enabled


def test_chosen_tags_are_never_ignored(clock, servers, admin_client):
    """Otherwise every server would be contacted."""
    assert plan(admin_client, tags=[servers[0].pk]).status_code == 200
    assert not Schedule.objects.get().is_enabled
    plan(admin_client, scope="tags", tags=[servers[0].pk])
    plan(admin_client)
    schedule = Schedule.objects.get()
    assert not schedule.is_limited and not schedule.tags.exists()


def test_deleting_a_tag_tells_its_schedules(clock, servers, admin_client):
    web, test = servers
    plan(admin_client, scope="tags", tags=[web.pk, test.pk])
    url = f"/tags/{test.pk}/delete/"
    assert "It limits: Schedule Collection." in admin_client.get(url).content.decode()
    admin_client.post(url)
    entry = AuditEntry.objects.get(action="tag deleted")
    assert entry.details == {"name": "Test", "color": "blue", "it limited": "Schedule Collection"}


def test_the_page_tells_the_failures(clock, servers, admin_client):
    plan(admin_client)
    clock.advance(seconds=1)
    jobs = Job.objects.filter(type="collect")
    jobs.filter(server__name="web-1").update(status="failed")
    jobs.filter(server__name="web-2").update(status="done")
    jobs.filter(server__name="db-1").delete()
    page = " ".join(admin_client.get("/schedules/").content.decode().split())
    assert "<strong>Failed: 1</strong>" in page and "Done: 1" in page
    assert "Never collected: 1" in page


@pytest.mark.parametrize("at", ["", "02:30"])
def test_a_missed_run_survives_a_change(clock, admin_client, at):
    edit(admin_client, is_enabled="on", hours="24", at=at)
    type(clock).now += timedelta(days=2)  # the worker is stopped
    before = number()
    edit(admin_client, is_enabled="on", hours="48", at=at)
    clock.advance(seconds=1)
    assert number() == before + 1
    clock.advance(seconds=1)
    assert number() == before + 1


def test_run_the_collections_now(clock, servers, admin_client):
    admin_client.force_login(User.objects.get())
    response = admin_client.post(COLLECT + "run/", follow=True)
    assert "requested for 3 servers" in response.content.decode()
    assert AuditEntry.objects.filter(action="collection requested").count() == 1
    response = admin_client.post(COLLECT + "run/", follow=True)
    assert "already queued or running" in response.content.decode()


def test_a_scheduled_collection_is_never_too_rare(admin_client):
    page = admin_client.get(COLLECT + "edit/").content.decode()
    assert "Every 2 days" in page and "Every week" not in page
    page = admin_client.get(URL + "edit/").content.decode()
    assert "Every week" in page and 'name="tags"' not in page
