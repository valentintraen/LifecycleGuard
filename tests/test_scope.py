"""Rights by tag (ACC-1): what an account or a token sees, page by page and object by object."""

import os
import re
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from django.apps import apps
from django.urls import reverse
from django.utils import timezone

from accounts import scope
from accounts.models import User
from accounts.roles import Role
from accounts.services import create_user
from api.models import Token
from audit.models import AuditEntry
from collect.models import Installation, Pin, PinReading
from exemptions import services as exemptions
from exemptions.models import Exemption
from inventory.models import Server, Tag
from jobs.models import Job
from jobs.services import enqueue
from scores.models import Epss
from vulns.models import CheckedPackage
from vulns.rules import RULES

from .test_dashboards import add, install  # noqa: F401
from .test_permissions import ACCESS, ADMINS, API

pytestmark = [pytest.mark.django_db, pytest.mark.tag_rights]

# Everything in the test data that only concerns the hidden servers.
SECRET = ("hush", "ghost", "9.9.9", "CVE-2026-0666")
ALONE = {"logout", "password_change"}  # the account itself, not the servers
PAGES = sorted(
    name for name, roles in ACCESS.items() if Role.MANAGER in roles and name not in ALONE
)
PAGES = [name for name in PAGES if "anonymous" not in ACCESS[name]]
ACTIONS = {"dashboard_export", "server_test", "server_collect", "collect_many", "job_restart"}
OBJECTS = {
    "server_detail": "server",
    "server_test": "server",
    "server_collect": "server",
    "installation_cves": "installation",
    "installation_mark": "installation",
    "exemption_undo": "mark",
    "job_restart": "job",
    "software_detail": "component",
}


def package(server, name, version, cve):
    """An installed package of the distribution, with an open CVE."""
    row = install(
        server,
        name,
        version,
        origin="package",
        provider="distribution",
        source_package=name,
        source_version=version,
    )
    now = timezone.now()
    checked, _ = CheckedPackage.objects.get_or_create(
        release=server.release,
        package=name,
        version=version,
        defaults={"seen_at": now, "imported_at": now, "dated_at": now, "rules": RULES},
    )
    checked.findings.get_or_create(
        cve=cve, defaults={"kind": "open", "is_minor": False, "opened_at": now}
    )
    return row


class World:
    """One visible server, one with another tag, and one without any tag."""

    def __init__(self, add):  # noqa: F811
        self.tag = Tag.objects.create(name="Shop")
        self.other_tag = Tag.objects.create(name="hush tag")
        self.seen, self.hidden, self.untagged = (
            add(name, {}) for name in ("web-1", "hush-1", "hush-2")
        )
        self.seen.tags.add(self.tag)
        self.hidden.tags.add(self.other_tag)
        now = timezone.now()
        self.rows = {self.seen: package(self.seen, "tool", "1.0-1", "CVE-2026-0001")}
        for server in (self.hidden, self.untagged):
            self.rows[server] = package(server, "ghost", "9.9.9", "CVE-2026-0666")
            install(server, "tool", "9.9.9", first_seen=now)
            install(server, "ghost", "9.9.8", first_seen=now, ended_at=now)
        for server in Server.objects.all():
            text = "hush" if server != self.seen else "own"
            Pin.objects.create(server=server, package=f"{text}-package", pin="origin x", file="x")
            PinReading.objects.create(server=server, state="read", checked_at=now, read_at=now)
        self.jobs = {
            server: Job.objects.create(
                type="collect",
                server=server,
                status="failed",
                started_at=now,
                finished_at=now,
                message="hush message" if server != self.seen else "own message",
            )
            for server in Server.objects.all()
        }
        self.marks = {}

    def key(self, kind, server):
        """The object of this kind that belongs to a server."""
        if kind == "server":
            return server.pk
        if kind == "job":
            return self.jobs[server].pk
        row = self.rows[server]
        if kind == "component":
            return row.component_id
        return self.mark(server).pk if kind == "mark" else row.pk

    def mark(self, server, tags=None):
        row = self.rows[server]
        target = exemptions.target_of(server.release, row)
        if target not in self.marks:
            self.marks[target] = Exemption.objects.create(
                **vars(target),
                cve="CVE-2026-0002",
                reason="hush reason" if server != self.seen else "own reason",
                state=["open", "", ""],
                author_name="alice",
                created_at=timezone.now(),
                tags=tags,
            )
        return self.marks[target]


@pytest.fixture
def world(add):  # noqa: F811
    return World(add)


@pytest.fixture
def log_in(client, make_user):
    def do(role=Role.MANAGER, *tags):
        user = make_user(f"{role}-{User.objects.count()}", role)
        user.tags.set(tags)
        client.force_login(user)
        return client

    return do


def address(world, name, server):
    if name in OBJECTS:
        return reverse(name, args=[world.key(OBJECTS[name], server)])
    if name == "cve_detail":
        cve = "CVE-2026-0001" if server == world.seen else "CVE-2026-0666"
        return reverse(name, args=[cve])
    return reverse(name, args=["software"] if name == "dashboard_export" else [])


def has_secret(page):
    return [text for text in SECRET if text.lower() in page.lower()]


# Pages


@pytest.mark.parametrize("name", [name for name in PAGES if name not in ACTIONS])
def test_page_only_shows_what_is_visible(world, log_in, name):
    query = {"server": world.seen.pk} if name in ("dashboard_server", "dashboard_history") else {}
    if name == "installation_mark":
        query = {"cve": "CVE-2026-0001"}
    url = address(world, name, world.seen)
    response = log_in(Role.MANAGER, world.tag).get(url, query)
    assert response.status_code == 200
    page = response.content.decode()
    assert has_secret(page) == []
    assert "No visible server" not in page
    if name != "calendar":  # no date is known
        assert any(text in page for text in ("web-1", "tool", "own-package", "No change"))
    # The test data would show it: an admin sees it on every page that is not about one object.
    if name not in OBJECTS and not query and name not in ("cve_detail", "calendar"):
        assert has_secret(log_in(Role.ADMIN).get(url).content.decode())


@pytest.mark.parametrize("name", sorted(OBJECTS))
def test_forbidden_object_does_not_exist(world, log_in, name):
    client = log_in(Role.MANAGER, world.tag)
    jobs = Job.objects.count()
    for server in (world.hidden, world.untagged):
        url = address(world, name, server)
        for method in ("get", "post"):
            response = getattr(client, method)(url)
            assert response.status_code in (404, 405), method
            assert has_secret(response.content.decode()) == []
    assert Job.objects.count() == jobs
    assert not Exemption.objects.exclude(closed_at=None).exists()
    assert log_in(Role.ADMIN).get(address(world, name, world.hidden)).status_code != 404


def test_cve_of_a_hidden_server_is_like_one_that_nobody_has(world, log_in):
    client = log_in(Role.VIEWER, world.tag)
    pages = [
        client.get(reverse("cve_detail", args=[cve])).content.decode().replace(cve, "CVE")
        for cve in ("CVE-2026-0666", "CVE-2026-0667")
    ]
    pages = [re.sub(r'name="csrfmiddlewaretoken" value="\w+"', "", page) for page in pages]
    assert pages[0] == pages[1]


@pytest.mark.parametrize(
    ("name", "query"),
    [
        ("server_list", {"tag": "other"}),
        ("software_list", {"tag": "other"}),
        ("cve_list", {"component": "ghost"}),
        ("dashboard_eol", {"component": "ghost"}),
        ("dashboard_places", {"component": "ghost"}),
        ("dashboard_places", {"tag": "other"}),
        ("dashboard_server", {"server": "hidden"}),
        ("dashboard_history", {"server": "hidden"}),
        ("dashboard_pins", {"server": "hidden"}),
        ("server_list", {"q": "hush-1"}),
        ("dashboard_places", {"status": "removed"}),
        ("cve_list", {"q": "0666"}),
        ("dashboard_pins", {"q": "package"}),
    ],
)
def test_filter_gives_nothing_more(world, log_in, name, query):
    keys = {"other": world.other_tag.pk, "hidden": world.hidden.pk}
    keys["ghost"] = world.rows[world.hidden].component_id
    query = {field: keys.get(value, value) for field, value in query.items()}
    page = log_in(Role.MANAGER, world.tag).get(reverse(name), query).content.decode()
    typed = {str(value).lower() for value in query.values()}
    assert [text for text in has_secret(page) if not any(text in one for one in typed)] == []
    assert "hush tag" not in page and "ghost" not in page


def test_counters(world, log_in):
    context = log_in(Role.VIEWER, world.tag).get("/").context
    assert context["servers"] == 1 and context["versions"] == 1
    assert context["changes_total"] == 0 and len(context["worst"]) == 1
    context = log_in(Role.ADMIN).get("/").context
    assert context["servers"] == 3 and context["changes_total"] == 6


def test_jobs_of_a_manager(world, log_in):
    Job.objects.create(type="eol_import", status="queued")
    enqueue(None, "collect", [world.hidden])
    context = log_in(Role.MANAGER, world.tag).get("/jobs/").context
    assert {job.server for job in context["page"]} == {world.seen}
    assert context["queued"] == 0
    job = Job.objects.get(type="eol_import")
    Job.objects.filter(pk=job.pk).update(status="failed")
    assert log_in(Role.MANAGER, world.tag).post(f"/jobs/{job.pk}/restart/").status_code == 404


def test_collection_of_everything_is_the_one_of_the_visible_servers(world, log_in):
    client = log_in(Role.MANAGER, world.tag)
    client.post("/servers/collect/", {"action": "all"})
    client.post("/servers/collect/", {"server": [world.hidden.pk, world.untagged.pk]})
    assert [job.server for job in Job.objects.filter(status="queued")] == [world.seen]


# Tags


@pytest.mark.parametrize("name", PAGES)
def test_without_any_server_every_page_says_so(world, log_in, name):
    empty = Tag.objects.create(name="Empty")
    for tags, text in (((), "No server is assigned to you."), ((empty,), "No server has one of")):
        client, url = log_in(Role.MANAGER, *tags), address(world, name, world.seen)
        response = client.get(url)
        page = response.content.decode()
        assert response.status_code == 200 and text in page and "Ask an admin" in page
        assert has_secret(page) == [] and "web-1" not in page
        assert not re.search(r"\b0 CVE|up to date|None found|No open CVE", page)
        response = client.post(url)
        assert response.status_code == 403 and text in response.content.decode()
    assert not Job.objects.filter(status="queued").exists()


def test_tags_followed_at_once(world, log_in):
    client = log_in(Role.VIEWER, world.tag)
    user, url = User.objects.get(role=Role.VIEWER), f"/servers/{world.seen.pk}/"
    assert client.get(url).status_code == 200
    # The server changes its tag, then the account gets it, then loses everything.
    world.seen.tags.set([world.other_tag])
    assert "No visible server" in client.get(url).content.decode()
    user.tags.add(world.other_tag)
    assert client.get(url).status_code == 200
    world.other_tag.delete()  # it never gives more
    assert "No visible server" in client.get(url).content.decode()


def test_several_tags_and_no_duplicate(world, log_in):
    world.seen.tags.add(world.other_tag)
    client = log_in(Role.VIEWER, world.tag, world.other_tag)
    page = client.get("/servers/")
    assert [server.name for server in page.context["page"]] == ["hush-1", "web-1"]
    assert client.get("/").context["servers"] == 2


def test_only_an_admin_gives_the_tags(world, log_in, admin_client, make_user):
    user = make_user("bob", Role.VIEWER)
    data = {"role": "viewer", "is_active": "on", "tags": [world.tag.pk]}
    admin_client.post(f"/users/{user.pk}/", data)
    assert list(user.tags.all()) == [world.tag]
    entry = AuditEntry.objects.get(action="user updated")
    assert entry.details == {"tags": ["", "Shop"]}
    assert "Shop" in admin_client.get("/users/").content.decode()
    client = log_in(Role.MANAGER, world.tag)
    assert client.post(f"/users/{user.pk}/", data | {"tags": []}).status_code == 403
    assert list(user.tags.all()) == [world.tag]


def test_admin_knows_who_sees_nothing(world, admin_client, make_user):
    assert "Users who see no server" not in admin_client.get("/").content.decode()
    make_user("bob", Role.VIEWER)
    make_user("former", Role.VIEWER, is_active=False)
    page = admin_client.get("/").content.decode()
    assert "Users who see no server: give them tags: 1" in page
    assert "None: choose tags" in admin_client.get("/users/").content.decode()


def test_admin_knows_whose_tags_have_no_server(world, admin_client, make_user):
    """No server matches the expression of this tag any more."""
    empty = Tag.objects.create(name="Empty")
    make_user("bob", Role.VIEWER).tags.add(empty)
    make_user("eve", Role.VIEWER).tags.add(empty, world.tag)
    token = Token.objects.create(name="Tool", expires_on="2099-01-01")
    token.tags.add(empty)
    page = admin_client.get("/").content.decode()
    assert "Users who see no server: give them tags: 1" in page
    assert "API tokens that see no server: give them tags: 1" in page
    for url in ("/users/", "/api-tokens/"):
        page = admin_client.get(url).content.decode()
        assert page.count("No server has these tags") == 1, url


def test_calendar_only_has_the_dates_of_the_visible_servers(world, log_in):
    dates = {"eol_date": timezone.now().date() + timedelta(days=30), "author": "alice"}
    for server, name in ((world.seen, "shown app"), (world.hidden, "hush app")):
        component = install(server, name, "3.1").component
        component.manual_dates.create(version="3.1", entered_at=timezone.now(), **dates)
    page = log_in(Role.VIEWER, world.tag).get("/calendar/").content.decode()
    assert "shown app" in page and "hush" not in page
    assert "hush app" in log_in(Role.ADMIN).get("/calendar/").content.decode()


def test_mark_is_not_to_verify_where_it_does_not_apply(world, admin_client):
    """The CVE is open there: it is not a version that inherits the mark."""
    row = world.rows[world.seen]
    CheckedPackage.objects.get(package="tool", version="1.0-1").findings.create(
        cve="CVE-2026-0002", kind="open", is_minor=False, opened_at=timezone.now()
    )
    package(world.hidden, "tool", "1.0-1", "CVE-2026-0002")
    world.mark(world.seen, tags=[world.tag.pk])
    page = admin_client.get(f"/installations/{row.pk}/cves/").content.decode()
    assert "own reason" in page
    assert "hush-1" not in page.split("Not verified on")[-1].split("</td>")[0]


def test_tag_says_whom_it_limits(world, admin_client, make_user):
    make_user("bob", Role.VIEWER).tags.add(world.tag)
    page = admin_client.get(f"/tags/{world.tag.pk}/delete/").content.decode()
    assert "User bob" in page


# API


@pytest.fixture
def token(db):
    def make(*tags, role=Role.MANAGER):
        row = Token(name=f"App {Token.objects.count()}", role=role)
        row.expires_on = timezone.now().date() + timedelta(days=9)
        secret = row.renew()
        row.save()
        row.tags.set(tags)
        return {"Authorization": f"Bearer {secret}"}

    return make


def api_address(world, name, server):
    keys = {"api_job": [world.jobs[server].pk], "api_servers": [], "api_collections": []}
    keys |= {"api_unknown": ["x"], "api_software": []}
    keys["api_cve"] = ["CVE-2026-0001" if server == world.seen else "CVE-2026-0666"]
    keys["api_software_servers"] = [world.rows[server].component_id]
    return reverse(name, args=keys.get(name, [server.pk]))


@pytest.mark.parametrize(
    "name", sorted(API - {"api_unknown", "api_collections", "api_cve", "api_software"})
)
def test_token_only_reads_what_is_visible(world, client, token, name):
    limited, everything = token(world.tag), token(world.tag, world.other_tag)
    answer = client.get(api_address(world, name, world.seen), headers=limited)
    assert answer.status_code == 200 and has_secret(answer.content.decode()) == []
    if name != "api_servers":
        url = api_address(world, name, world.hidden)
        assert client.get(url, headers=limited).status_code == 404
        assert client.get(url, headers=everything).status_code == 200
        if name == "api_software_servers":  # the hidden server has it too
            assert "hush-2" not in client.get(url, headers=everything).content.decode()
            return
        url = api_address(world, name, world.untagged)
        assert client.get(url, headers=everything).status_code == 404


@pytest.mark.parametrize(
    ("hidden", "nobody"),
    [
        ("cves/CVE-2026-0666/", "cves/CVE-2026-0667/"),
        ("software/?q=ghost", "software/?q=nobody"),
        ("software/{ghost}/servers/", "software/999999/servers/"),
        ("software/{ghost}/servers/?version=9.9.9", "software/999999/servers/?version=9.9.9"),
        ("software/{tool}/servers/?version=9.9.9", "software/{tool}/servers/?version=9.9.8"),
    ],
)
def test_search_never_tells_what_a_hidden_server_has(world, client, token, hidden, nobody):
    keys = {"ghost": world.rows[world.hidden].component_id}
    keys["tool"] = world.rows[world.seen].component_id
    headers, found = token(world.tag), []
    for path in (hidden, nobody):
        answer = client.get(f"/api/v1/{path.format(**keys)}", headers=headers)
        text = answer.content.decode().replace(path.split("/")[1], "")  # what was asked for
        assert has_secret(text) == []
        found.append((answer.status_code, answer.json() | {"cve": ""}))
    assert found[0] == found[1]


def test_search_only_counts_the_visible_servers(world, client, token):
    headers = token(world.tag)
    [row] = client.get("/api/v1/software/", headers=headers).json()["results"]
    assert row["name"] == "tool" and row["servers"] == 1
    assert [version["version"] for version in row["versions"]] == ["1.0-1"]
    answer = client.get(f"/api/v1/software/{row['id']}/servers/", headers=headers).json()
    assert [found["server"] for found in answer["results"]] == ["web-1"]


def test_token_only_collects_what_is_visible(world, client, token):
    body = {"servers": [world.seen.pk, world.hidden.pk]}
    url = reverse("api_collections")
    fields = {"content_type": "application/json", "headers": token(world.tag)}
    answer = client.post(url, body, **fields).json()
    assert [row["server_id"] for row in answer["refused"]] == [world.hidden.pk]
    assert answer["refused"][0]["reason"] == "It does not exist."
    assert [job.server for job in Job.objects.filter(status="queued")] == [world.seen]


@pytest.mark.parametrize("name", sorted(API))
def test_token_without_tags_sees_nothing(world, client, token, name):
    method = "post" if name == "api_collections" else "get"
    url = api_address(world, name, world.seen)
    answer = getattr(client, method)(url, headers=token())
    assert answer.status_code == 403 and "No server is visible" in answer.json()["error"]


def test_admin_changes_the_tags_of_a_token(world, client, admin_client, token):
    headers = token()
    row = Token.objects.get()
    page = admin_client.get("/").content.decode()
    assert "API tokens that see no server: give them tags: 1" in page
    admin_client.post(f"/api-tokens/{row.pk}/", {"tags": [world.tag.pk]})
    assert client.get("/api/v1/servers/", headers=headers).json()["count"] == 1
    entry = AuditEntry.objects.get(action="API token updated")
    assert entry.details == {"tags": ["", "Shop"]}


# Marks


@pytest.fixture
def shared(world):
    """The hidden server has the same package as the visible one."""

    def do(server):
        return package(server, "tool", "1.0-1", "CVE-2026-0001")

    return do


def confirm(client, row):
    url = reverse("installation_mark", args=[row.pk])
    page = client.get(url, {"cve": "CVE-2026-0001"}).content.decode()
    seen = re.search(r'name="seen" value="(\w+)"', page)
    data = {
        "cve": "CVE-2026-0001",
        "reason": "This module is not used.",
        "seen": seen[1] if seen else "",
    }
    return page, client.post(url, data)


def is_open(server):
    from dashboards.fleet import Fleet

    return {
        cve
        for entry in Fleet([server.pk]).checked
        for cve in entry.found
        if entry.row.component.name == "tool"
    } == {"CVE-2026-0001"}


def test_manager_marks_what_is_entirely_visible(world, log_in, shared):
    client, row = log_in(Role.MANAGER, world.tag), world.rows[world.seen]
    confirm(client, row)
    mark = Exemption.objects.get()
    assert mark.tags == [world.tag.pk] and not is_open(world.seen)
    # The same version arrives on servers that the author does not see: the CVE is open there.
    for server in (world.hidden, world.untagged):
        shared(server)
        assert is_open(server)
    assert not is_open(world.seen)
    # The author sees more servers since: the mark does not follow.
    User.objects.get(role=Role.MANAGER).tags.add(world.other_tag)
    assert is_open(world.hidden)
    # A new server with the tag of that day is concerned.
    world.untagged.tags.add(world.tag)
    assert not is_open(world.untagged)
    # The pages of the servers say the same thing.
    admin = log_in(Role.ADMIN)
    for server, is_marked in ((world.seen, True), (world.hidden, False)):
        own = Installation.objects.get(server=server, component__name="tool", version="1.0-1")
        page = admin.get(f"/installations/{own.pk}/cves/").content.decode()
        assert ("Not concerned: 1" in page) is is_marked


def test_manager_cannot_decide_for_a_hidden_server(world, log_in, shared):
    shared(world.hidden)
    client = log_in(Role.MANAGER, world.tag)
    page, response = confirm(client, world.rows[world.seen])
    for text in (page, response.content.decode()):
        assert "ask an admin to decide" in text and has_secret(text) == []
    assert not Exemption.objects.exists()


def test_hidden_server_that_arrives_before_the_confirmation(world, log_in, shared):
    client, row = log_in(Role.MANAGER, world.tag), world.rows[world.seen]
    url = reverse("installation_mark", args=[row.pk])
    page = client.get(url, {"cve": "CVE-2026-0001"}).content.decode()
    seen = re.search(r'name="seen" value="(\w+)"', page)[1]
    shared(world.hidden)
    client.post(url, {"cve": "CVE-2026-0001", "reason": "This module is not used.", "seen": seen})
    assert not Exemption.objects.exists()


def test_undo_follows_the_same_rule(world, log_in, shared):
    row = shared(world.hidden)
    confirm(log_in(Role.ADMIN), row)
    mark = Exemption.objects.get()
    assert mark.tags is None and not is_open(world.hidden) and not is_open(world.seen)
    client, url = log_in(Role.MANAGER, world.tag), reverse("exemption_undo", args=[mark.pk])
    page = client.get(url).content.decode()
    assert "ask an admin to decide" in page and has_secret(page) == []
    client.post(url)
    mark.refresh_from_db()
    assert mark.closed_at is None
    world.hidden.tags.add(world.tag)
    client.post(url)
    mark.refresh_from_db()
    assert mark.closed_at is not None


def test_admin_decides_after_a_manager(world, log_in, shared):
    confirm(log_in(Role.MANAGER, world.tag), world.rows[world.seen])
    row = shared(world.hidden)
    confirm(log_in(Role.ADMIN), row)
    former, new = Exemption.objects.order_by("pk")
    assert former.closing == "replaced" and new.tags is None
    assert not is_open(world.hidden) and not is_open(world.seen)


def test_marks_of_two_servers_do_not_change_the_numbers(world, log_in, shared):
    """The two servers have the same version, and only one has the mark."""
    Epss.objects.create(cve="CVE-2026-0001", score=0.5, percentile=0.99)
    confirm(log_in(Role.MANAGER, world.tag), world.rows[world.seen])
    shared(world.hidden)
    admin = log_in(Role.ADMIN)
    [row] = [row for row in admin.get("/cves/").context["page"] if row.cve == "CVE-2026-0001"]
    assert row.servers == {world.hidden.pk}
    page = admin.get("/cves/CVE-2026-0001/").context
    assert page["concerned"] == 2
    assert {item["server"].name: bool(item["item"].mark) for item in page["rows"]} == {
        "web-1": True,
        "hush-1": False,
    }


def test_reminder_of_a_decision_that_is_over(world, log_in, admin):
    """Everybody still reads it (CVE-13), except what concerns a server that they do not see."""
    row = world.rows[world.seen]
    url = reverse("installation_cves", args=[row.pk])
    confirm(log_in(Role.MANAGER, world.tag), row)
    client = log_in(Role.ADMIN)
    client.post(reverse("exemption_undo", args=[Exemption.objects.get().pk]))
    for client in (log_in(Role.ADMIN), log_in(Role.VIEWER, world.tag)):
        [mark] = client.get(url).context["former_marks"]
        assert mark.reason == "This module is not used."
    # The one of another server is told to nobody on this page.
    Exemption.objects.update(tags=[world.other_tag.pk])
    assert log_in(Role.ADMIN).get(url).context["former_marks"] == []


def test_the_name_of_a_hidden_version_is_not_told_by_a_decision(world, log_in):
    """The same CVE was marked for another version, which is only on a hidden server."""
    other = package(world.hidden, "tool", "9.9.9-1", "CVE-2026-0001")
    confirm(log_in(Role.ADMIN), other)
    url = reverse("installation_cves", args=[world.rows[world.seen].pk])
    assert "9.9.9-1" in log_in(Role.ADMIN).get(url).content.decode()
    assert has_secret(log_in(Role.VIEWER, world.tag).get(url).content.decode()) == []


def test_verified_only_has_the_visible_servers(world, log_in, shared):
    row = shared(world.hidden)
    confirm(log_in(Role.ADMIN), row)
    keys = [Exemption.objects.get().pk]
    with scope.limited_to([world.tag.pk]):
        assert {pk for _, pk in exemptions.verified_of(keys)} == {world.rows[world.seen].pk}
    assert len(exemptions.verified_of(keys)) == 2


def test_a_version_is_one_row_whatever_the_marks_of_the_others(world, log_in, shared):
    shared(world.hidden)
    world.mark(world.seen, [world.tag.pk])  # of another CVE
    page = log_in(Role.ADMIN).get("/cves/CVE-2026-0001/")
    assert [place["servers"] for place in page.context["places"]] == [2]
    assert page.context["to_treat"] == 1


# The rule itself


def test_a_request_sees_nothing_before_the_account_is_known(world, rf):
    from accounts.access import AccessMiddleware

    with scope.everything():
        assert AccessMiddleware(lambda _: list(Server.objects.all()))(rf.get("/")) == []


def test_the_tags_given_with_a_new_account_are_kept(world, admin):
    user = User(username="new", role=Role.VIEWER)
    create_user(admin, user, "a-long-password-1", [world.tag])
    assert list(user.tags.all()) == [world.tag]


def test_nothing_is_visible_before_the_account_is_known(world):
    with scope.limited_to(()):
        assert not Server.objects.exists() and not Installation.objects.exists()
        assert not Tag.objects.exists() and not Pin.objects.exists()
        assert not Job.objects.exists()
        with scope.everything():
            assert Server.objects.count() == 3
        assert not Server.objects.exists()
    assert Server.objects.count() == 3  # the worker


def test_every_table_with_a_server_is_limited():
    links = {"inventory.ServerTag"}  # read where the marks are compared, and by the admins
    for model in apps.get_models():
        fields = [field for field in model._meta.concrete_fields if field.related_model is Server]
        if fields and model._meta.label not in links:
            assert type(model._default_manager).__name__ == "Scoped", model


ALLOWED = {
    # What reads every server, whoever asks. Each new use is a decision, to review.
    "accounts/scope.py": {"everything"},
    "exemptions/services.py": {"everything", "ServerTag"},  # the answer is only yes or no
    "dashboards/fleet.py": {"ServerTag"},  # the tags of servers that are already visible
    "inventory/forms.py": {"ServerTag"},  # admin
    "inventory/models.py": {"ServerTag"},  # audit log
    "inventory/services.py": {"ServerTag"},  # admin
}


def test_what_is_not_limited_is_known():
    root, found = Path(__file__).parent.parent, {}
    words = r"scope\.(everything|limited_to)\(|def (everything)\(|(_base_manager)|\.(raw)\("
    words += r"|(ServerTag)\.objects|(\"installations__|installations__\w+=)"
    for file in root.glob("*/*.py"):
        if file.parent.name in ("tests", ".venv", "demo") or "migrations" in file.parts:
            continue
        for match in re.findall(words, file.read_text()):
            name = str(file.relative_to(root))
            found.setdefault(name, set()).add(next(filter(None, match)))
    assert found.pop("lifecycle/services.py") == {'"installations__', "installations__ended_at="}
    assert found.pop("accounts/access.py") == {"limited_to"}
    assert found.pop("api/access.py") == {"limited_to"}
    assert found == ALLOWED


def test_pages_that_only_an_admin_opens():
    """Whoever can change what decides the rights sees every server."""
    prefixes = ("tag_", "server_edit", "server_create", "server_delete", "user_", "token_")
    prefixes += (
        "webhook_",
        "contact_",
        "notification_",
        "component_",
        "eol_",
        "nvdproduct_",
        "schedule_",
        "cve_import",
    )
    names = [name for name in ACCESS if name.startswith(prefixes)]
    assert len(names) > 30
    assert all(ACCESS[name] == ADMINS for name in names)


def test_the_web_server_sees_nothing_outside_a_request():
    """A thread, or a file that is sent once the request is over, must not see every server."""
    program = (
        "import threading, config.wsgi\n"
        "from accounts import scope\n"
        "seen = [scope.current()]\n"
        "thread = threading.Thread(target=lambda: seen.append(scope.current()))\n"
        "thread.start(); thread.join()\n"
        "with scope.everything(): seen.append(scope.current())\n"
        "with scope.limited_to([1]): seen.append(scope.current())\n"
        "print(seen)\n"
    )
    environment = os.environ | {"DJANGO_SETTINGS_MODULE": "config.settings_dev"}
    done = subprocess.run(  # noqa: S603
        [sys.executable, "-c", program], env=environment, capture_output=True, text=True, timeout=60
    )
    assert done.stdout.strip() == "[frozenset(), frozenset(), None, frozenset({1})]", done.stderr
