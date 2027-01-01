"""The API: who can use it, and the same answers as the pages."""

import json
from dataclasses import replace
from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from accounts.roles import Role
from api import content
from api.models import Token, digest
from audit.models import AuditEntry
from catalog.models import Component
from collect.models import Installation
from dashboards.fleet import Fleet
from inventory.models import Server, Tag
from jobs.models import Job
from lifecycle.models import Cycle
from nvd.models import Vulnerability
from vulns import services as vulns
from vulns.models import CheckedPackage

from .test_cves import packages  # noqa: F401
from .test_dashboards import add, dates, fleet, install  # noqa: F401
from .test_permissions import API


@pytest.fixture
def make_token(db):
    def make(role=Role.VIEWER, **fields):
        token = Token(name=f"Tool {Token.objects.count()}", role=role)
        token.expires_on = timezone.now().date()
        secret = token.renew()
        for name, value in fields.items():
            setattr(token, name, value)
        token.save()
        return secret

    return make


@pytest.fixture
def ask(client, make_token):
    """ask("servers/") is the answer to an application that can read."""
    secret = make_token()

    def do(path, status=200, token=secret, method="get", **fields):
        headers = {"Authorization": f"Bearer {token}"}
        response = getattr(client, method)(f"/api/v1/{path}", headers=headers, **fields)
        assert response.status_code == status, response.content
        assert response["Content-Type"] == "application/json"
        assert "no-store" in response["Cache-Control"]
        return response.json()

    return do


# Access


def places(server):
    job = Job.objects.create(type="collect", server=server, status="done")
    for name in sorted(API):
        keys = {"api_job": [job.pk], "api_servers": [], "api_collections": []}
        keys |= {"api_unknown": ["x"], "api_cve": ["CVE-2026-0001"], "api_software": []}
        keys["api_software_servers"] = [server.installations.first().component_id]
        yield name, reverse(name, args=keys.get(name, [server.pk]))


def test_a_valid_token_is_needed_everywhere(add, client, admin_client, make_token):  # noqa: F811
    server = add("web-1", {"tool": "1.0"})
    wrong = {
        "none": "",
        "other": "Bearer lcg_other",
        "empty": "Bearer ",
        "basic": f"Basic {make_token()}",
        "revoked": f"Bearer {make_token(revoked_at=timezone.now())}",
        "expired": f"Bearer {make_token(expires_on=timezone.now().date() - timedelta(days=1))}",
        "hash": f"Bearer {digest(make_token())}",
    }
    number = Job.objects.count() + 1
    for name, url in places(server):
        for why, value in wrong.items():
            for one in (client, admin_client):  # the session of an admin gives no right
                for method in ("get", "post"):
                    answer = getattr(one, method)(url, headers={"Authorization": value})
                    assert answer.status_code == 401, (name, why, method)
                    assert answer["WWW-Authenticate"].startswith("Bearer")
    assert Job.objects.count() == number


def test_each_right(add, client, make_token):  # noqa: F811
    server = add("web-1", {"tool": "1.0"})
    reader, manager = make_token(), make_token(Role.MANAGER)
    for name, url in places(server):
        is_post = name == "api_collections"
        for token in (reader, manager):
            right = {"headers": {"Authorization": f"Bearer {token}"}}
            if is_post:
                right |= {"data": {"servers": [server.pk]}, "content_type": "application/json"}
            call, other = (client.post, client.get) if is_post else (client.get, client.post)
            refused = is_post and token == reader
            expected = {"api_collections": 202, "api_unknown": 404}.get(name, 200)
            assert call(url, **right).status_code == (403 if refused else expected)
            answer = other(url, headers=right["headers"])
            assert answer.status_code == (403 if refused else 405)


def test_no_browser_can_be_used_by_another_site(add, client, make_token):  # noqa: F811
    from django.test import Client

    strict = Client(enforce_csrf_checks=True)
    headers = {"Authorization": f"Bearer {make_token(Role.MANAGER)}"}
    data = {"data": {"servers": [add("web-1", {}).pk]}, "content_type": "application/json"}
    assert strict.post("/api/v1/collections/", headers=headers, **data).status_code == 202


def test_the_last_use_is_known(ask):
    ask("servers/")
    first = Token.objects.get().last_used_at
    assert first
    ask("servers/")
    assert Token.objects.get().last_used_at == first  # once per minute


# Tokens


def test_a_token_is_displayed_once(admin_client, client, caplog):
    day = timezone.now().date() + timedelta(days=30)
    data = {"name": "Tool", "role": "viewer", "expires_on": day}
    page = admin_client.post("/api-tokens/new/", data)
    assert "no-store" in page["Cache-Control"]
    secret = page.context["secret"]
    assert secret.startswith("lcg_") and len(secret) > 40 and secret in page.content.decode()
    token = Token.objects.get()
    assert token.digest == digest(secret) and secret not in str(vars(token))
    pages = [admin_client.get(url).content.decode() for url in ("/api-tokens/", "/audit/")]
    assert not [page for page in pages if secret in page or token.digest in page]
    assert secret not in caplog.text and secret not in str(AuditEntry.objects.values())
    right = {"headers": {"Authorization": f"Bearer {secret}"}}
    assert client.get("/api/v1/servers/", **right).status_code == 200
    admin_client.post(f"/api-tokens/{token.pk}/revoke/")
    assert client.get("/api/v1/servers/", **right).status_code == 401
    assert AuditEntry.objects.first().action == "API token revoked"
    assert admin_client.post(f"/api-tokens/{token.pk}/revoke/").status_code == 404


@pytest.mark.parametrize("change", [{"role": "admin"}, {"days": -1}, {"days": 900}, {"name": ""}])
def test_wrong_tokens(admin_client, change):
    day = timezone.now().date() + timedelta(days=change.pop("days", 1))
    data = {"name": "Tool", "role": "viewer", "expires_on": day} | change
    page = admin_client.post("/api-tokens/new/", data).content.decode()
    assert "errorlist" in page and not Token.objects.exists()


# Content


def test_the_servers_are_those_of_the_page(fleet, ask, admin_client):  # noqa: F811
    tag = Tag.objects.create(name="Web")
    tag.servers.set(Server.objects.filter(name="ended"))
    for query in (
        "",
        "?state=ended",
        "?state=unknown",
        "?seen=late",
        "?q=supp",
        f"?tag={tag.pk}",
    ):
        answer = ask(f"servers/{query}")
        page = admin_client.get(f"/servers/{query}").context["page"]
        assert [row["id"] for row in answer["results"]] == [server.pk for server in page]
        assert answer["count"] == len(answer["results"]) > 0
    states = {row["name"]: row for row in ask("servers/")["results"]}
    assert states["ended"]["state"] == "ended" and states["ended"]["tags"] == ["Web"]
    assert states["never"]["state"] == "unknown" and states["never"]["is_old"]
    assert states["ended"]["unknown_versions"] == 1
    assert states["never"]["last_collection"] is None
    assert states["ended"] == ask(f"servers/{states['ended']['id']}/")


@pytest.mark.parametrize(
    "query",
    [
        "state=x",
        "tag=99",
        "status=x",
        "groupe=1",
        "page=0",
        "page=2",
        "page=x",
        "state=",
        "state=ended&state=ended",
        "page=" + "9" * 5000,
    ],
)
def test_a_wrong_filter_never_gives_every_server(fleet, ask, query):  # noqa: F811
    assert "error" in ask(f"servers/?{query}", 400)


def test_the_pages_have_everything(add, ask, monkeypatch):  # noqa: F811
    monkeypatch.setattr("api.views.PAGE", 2)
    for number in range(5):
        add(f"web-{number}", {})
    found = [row["name"] for page in (1, 2, 3) for row in ask(f"servers/?page={page}")["results"]]
    assert found == [f"web-{number}" for number in range(5)]


def test_the_components(fleet, ask):  # noqa: F811
    server = Server.objects.get(name="ended")
    answer = ask(f"servers/{server.pk}/components/")
    other, tool = answer["results"]
    assert (tool["component"], tool["version"]) == ("tool", "1.5")
    assert tool["end_of_life"]["state"] == "ended" and tool["end_of_life"]["date"]
    assert other["end_of_life"]["state"] == "unknown" and other["end_of_life"]["reason"]
    # Nothing was compared: never "0 CVE" alone.
    assert tool["cves"]["is_complete"] is False and tool["cves"]["not_checked"]
    assert tool["end_of_life"]["product"] == "Tool" and not tool["end_of_life"]["entered_by"]
    assert answer["data"]["epss"] == {"dated_at": None, "is_old": True}


def test_the_cves_are_those_of_the_page(packages, ask):  # noqa: F811
    Component.objects.update(detection_changed_at=None)  # collected after the last change
    fleet_ = Fleet()
    from dashboards.services import server_cves

    expected = server_cves(fleet_)
    for server in Server.objects.all():
        answer = ask(f"servers/{server.pk}/cves/")
        states = {"open": "found", "not_concerned": "marked", "unimportant": "minor"}
        for state, name in states.items():
            found = {row["cve"] for row in answer["results"] if row["state"] == state}
            assert found == set(getattr(expected[server.pk], name)), (server, state)
        assert answer["is_complete"] == expected[server.pk].is_known
        assert answer["is_complete"] or answer["not_checked"]
    server = Server.objects.get(name="web-1")
    rows = {
        (row["cve"], row["component"]): row for row in ask(f"servers/{server.pk}/cves/")["results"]
    }
    assert rows["CVE-2026-0001", "tool"]["priority"] == "P1"
    row = rows["CVE-2026-0002", "other"]
    assert row["priority"] is None and row["is_scored"] is False and row["epss"] is None
    now = timezone.now()
    values = {"content": {"exploited": "2026-12-20", "scores": []}, "status": "Analyzed"}
    values |= {"published_at": now, "modified_at": now}
    Vulnerability.objects.create(cve="CVE-2026-0002", **values)
    rows = {row["cve"]: row for row in ask(f"servers/{server.pk}/cves/")["results"]}
    row = rows["CVE-2026-0002"]
    assert row["priority"] == "P1" and row["is_exploited"] and row["is_scored"] is False


def test_the_cves_that_a_database_does_not_publish(packages, ask, monkeypatch):  # noqa: F811
    """The one of the Red Hat family only has the CVEs that are fixed."""
    Component.objects.update(detection_changed_at=None)  # collected after the last change
    server = Server.objects.get(name="web-1")
    assert ask(f"servers/{server.pk}/cves/")["is_complete"]
    summaries = vulns.summaries

    def without_unfixed(release, rows):
        return [replace(summary, only_fixed=True) for summary in summaries(release, rows)]

    monkeypatch.setattr(vulns, "summaries", without_unfixed)
    answer = ask(f"servers/{server.pk}/cves/")
    assert not answer["is_complete"]
    assert "does not publish the CVEs without a fix" in str(answer["not_checked"])
    for row in ask(f"servers/{server.pk}/components/")["results"]:
        assert row["cves"]["is_complete"] is False


def test_a_suspended_server_is_old_too(add, ask):  # noqa: F811
    never = add("web-1", {}, age=None, is_suspended=True)
    old = add("web-2", {"tool": "1.0"}, age=timedelta(days=400), is_suspended=True)
    for server in (never, old):
        for path in ("", "components/", "cves/"):
            answer = ask(f"servers/{server.pk}/{path}")
            assert answer["is_old"] and answer["is_suspended"]
    answer = ask(f"servers/{old.pk}/cves/")
    assert not answer["is_complete"] and "more than 3 days" in str(answer["not_checked"])


def test_what_is_not_known_is_null(packages, ask):  # noqa: F811
    """Each field of the table "What is not known" of docs/api.md."""
    Vulnerability.objects.all().delete()
    server = Server.objects.get(name="web-1")
    Job.objects.filter(server=server).update(unknown=[{"component": "other", "reason": "x"}])
    for path in ("", "components/", "cves/"):
        answer = ask(f"servers/{server.pk}/{path}")
        assert answer["undetermined_components"] == ["other"] and answer["last_collection"]
        assert answer["is_old"] is False
    assert not ask(f"servers/{server.pk}/cves/")["is_complete"]
    assert {row["is_exploited"] for row in ask(f"servers/{server.pk}/cves/")["results"]} == {None}
    row = ask(f"servers/{server.pk}/components/")["results"][0]
    assert row["is_last_of_its_cycle"] is None and row["cves"]["open"] is not None
    CheckedPackage.objects.all().delete()
    row = ask(f"servers/{server.pk}/components/")["results"][0]
    assert row["cves"]["open"] is None and row["cves"]["unimportant"] is None


def test_the_last_version_is_not_the_one_of_a_distribution(add, dates, ask):  # noqa: F811
    Cycle.objects.filter(name="3").update(latest="3.9")
    server = add("web-1", {"tool": "3.1"})
    install(server, "tool", "3.2", origin="package", provider="distribution")
    rows = ask(f"servers/{server.pk}/components/")["results"]
    found = {row["origin"]: row["last_version_of_the_cycle"] for row in rows}
    assert found == {"docker": "3.9", "package": None}


def test_a_collection_that_ends_during_the_answer(packages, ask, monkeypatch):  # noqa: F811
    server = Server.objects.get(name="web-1")

    class Changed(content.Places):
        def __init__(self, *args):
            super().__init__(*args)
            server.installations.filter(component__name="tool").update(full_version="0.9-1")

    monkeypatch.setattr(content, "Places", Changed)
    answer = ask(f"servers/{server.pk}/cves/")
    assert not answer["is_complete"] and answer["not_checked"][0]["component"] == "tool"


def test_a_revocation_is_always_logged(admin_client, make_token, monkeypatch):
    make_token()
    monkeypatch.setattr("api.views.record", lambda *_: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        admin_client.post(f"/api-tokens/{Token.objects.get().pk}/revoke/")
    assert Token.objects.get().revoked_at is None


def test_the_urgent_ones_come_first(packages, ask):  # noqa: F811
    server = Server.objects.get(name="web-1")
    rows = ask(f"servers/{server.pk}/cves/")["results"]
    assert [(row["state"], row["priority"]) for row in rows] == [
        ("open", "P1"),
        ("open", "P1"),
        ("open", None),
        ("unimportant", None),
    ]


def test_what_is_not_checked_is_never_an_empty_list(add, ask):  # noqa: F811
    never, empty = add("never", {}, age=None), add("web-1", {"tool": "1.0"})
    for server in (never, empty):
        answer = ask(f"servers/{server.pk}/cves/")
        assert answer["results"] == [] and answer["is_complete"] is False
    assert answer["not_checked"][0]["component"] == "tool" and answer["not_checked"][0]["reasons"]
    Installation.objects.update(ended_at=timezone.now())
    assert ask(f"servers/{empty.pk}/components/")["results"] == []


# Collections


def test_collections(add, ask, make_token):  # noqa: F811
    first, second = add("web-1", {}), add("web-2", {}, is_suspended=True)
    Job.objects.all().delete()
    token = make_token(Role.MANAGER)
    post = {"method": "post", "token": token, "content_type": "application/json"}
    data = {"servers": [first.pk, second.pk, 9999, 9999]}
    answer = ask("collections/", 202, data=data, **post)
    assert answer["requested"] == 1
    assert [row["server_id"] for row in answer["refused"]] == [9999, second.pk]
    [job] = answer["jobs"]
    assert job["server_id"] == first.pk and not job["is_finished"]
    entry = AuditEntry.objects.get()
    assert entry.author is None and "API: Tool" in str(vars(entry))
    assert Job.objects.get().author.get_username().startswith("API: Tool")
    # Already requested: the same collection is given.
    again = ask("collections/", 202, data=data, **post)
    assert again["requested"] == 0 and again["jobs"] == [job]
    unknown = [{"component": "tool", "reason": "x"}]
    Job.objects.update(status="done", unknown=unknown, finished_at=timezone.now())
    done = ask(f"collections/{job['id']}/")
    assert done["is_finished"] and done["undetermined"] == unknown


@pytest.mark.parametrize(
    "body",
    ["", "x", "[]", "{}", '{"servers": 1}', '{"servers": []}', '{"servers": ["1"]}', "[" * 9000]
    + ['{"servers": [true]}', '{"servers": [-1]}', '{"servers": [99999999999999999999]}']
    + [json.dumps({"servers": [1] * 1001}), json.dumps({"servers": [1], "x": "x" * 100_000})],
)
def test_wrong_collections(ask, make_token, body):
    post = {"method": "post", "token": make_token(Role.MANAGER)}
    assert "error" in ask("collections/", 400, data=body, content_type="application/json", **post)


@pytest.mark.parametrize(
    "path", ["servers/9/", "x/", "servers", "servers/9/cves/", "servers/9/components/"]
)
def test_what_does_not_exist(ask, path):
    assert "error" in ask(path, 404)


@pytest.mark.parametrize(
    "path", ["servers/1/cves/?priority=1", "servers/1/?x=1", "collections/1/?x"]
)
def test_an_unknown_filter_is_refused_everywhere(ask, path):
    assert "Unknown filter" in ask(path, 400)["error"]


def test_only_collections_can_be_followed(ask):
    job = Job.objects.create(type="epss_import")
    assert "error" in ask(f"collections/{job.pk}/", 404)
