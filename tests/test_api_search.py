"""Search of a CVE and of a software with the API (API-5)."""

# Fixtures imported from the other tests:
# ruff: noqa: F811

from collections import Counter
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from catalog.models import Component
from collect.models import Installation
from dashboards import advice
from dashboards.advice import ONLY_FIXED
from dashboards.rules import INACTIVE
from exemptions.models import Exemption
from exemptions.rules import target_of
from inventory.models import Server
from jobs.models import Job
from nvd.models import Vulnerability
from vulns.models import CheckedPackage

from .test_api import ask, make_token  # noqa: F401
from .test_cves import packages as debian  # noqa: F401
from .test_dashboards import add, dates, fleet, install  # noqa: F401


@pytest.fixture
def packages(debian):  # noqa: F811
    """Every server was collected after the last change of the catalog, and the NVD has the CVEs."""
    Component.objects.update(detection_changed_at=None)
    Vulnerability.objects.all().delete()
    for number in ("0001", "0002", "0003", "0999"):
        publish(f"CVE-2026-{number}")
    return debian


def publish(cve, **fields):
    now = timezone.now()
    values = {"published_at": now, "modified_at": now, "status": "Analyzed"}
    content = {"configurations": [], "affected": [{"vendor": "example", "product": "other"}]}
    return Vulnerability.objects.create(cve=cve, **values | {"content": content} | fields)


def mark(server, name, cve):
    row = server.installations.get(component__name=name)
    return Exemption.objects.create(
        **vars(target_of(server.release, row)),
        cve=cve,
        reason="Not used here.",
        state=["open", "", ""],
        was_urgent=True,
        author_name="alice",
        created_at=timezone.now(),
    )


@pytest.mark.parametrize("number", [1, 2, 3])
def test_a_cve_has_the_rows_of_its_page(packages, ask, admin_client, number):
    """Open, without a fix, unimportant and marked: the same calculation."""
    mark(Server.objects.get(name="web-1"), "other", "CVE-2026-0001")
    cve = f"CVE-2026-000{number}"
    answer = ask(f"cves/{cve}/")
    page = admin_client.get(f"/cves/{cve}/").context
    shown = Counter(
        (row["server"].name, row["component"].name, row["item"].found.field, bool(row["item"].mark))
        for row in page["rows"]
    )
    found = Counter(
        (row["server"], row["component"], row["result"], row["state"] == "not_concerned")
        for row in answer["results"]
    )
    assert any(is_marked for *_, is_marked in found) == (number == 1)
    assert found == shown and answer["count"] == sum(shown.values()) > 0
    assert answer["priority"] == (f"P{page['priority'].level}" if page["priority"].level else None)
    assert answer["is_exploited"] == page["is_exploited"]


def test_the_fields_of_a_cve(packages, ask):
    mark(Server.objects.get(name="web-1"), "other", "CVE-2026-0001")
    answer = ask("cves/CVE-2026-0001/")
    assert answer["cve"] == "CVE-2026-0001" and answer["priority"] == "P1"
    # The API does not read what a version of the same package has elsewhere: one row for each.
    rows = {(row["server"], row["component"]): row for row in answer["results"]}
    assert rows["web-1", "tool"]["fixed_in"] == "1.0-2"
    assert rows["web-1", "tool"]["state"] == "open"
    assert rows["web-2", "tool"]["decision"] is None
    marked = rows["web-1", "other"]
    assert marked["state"] == "not_concerned" and marked["fixed_in"] is None
    assert marked["decision"]["reason"] == "Not used here."
    assert marked["decision"]["author"] == "alice" and marked["decision"]["date"]
    assert answer["states"]["open"] == 2
    assert {row["state"] for row in ask("cves/CVE-2026-0003/")["results"]} == {"unimportant"}


def test_an_empty_answer_says_what_is_not_known(packages, ask):
    """Ubuntu is not compared: nothing says that this server is not concerned."""
    answer = ask("cves/CVE-2026-0999/")
    assert answer["results"] == [] and answer["count"] == 0
    assert answer["is_known"] is True and answer["is_exploited"] is False
    assert answer["is_scored"] is False and answer["priority"] is None
    assert answer["is_complete"] is False
    [row] = answer["not_checked"]
    assert row["component"] == "tool" and row["servers"] == 1 and row["reasons"]
    Server.objects.get(name="web-3").delete()
    answer = ask("cves/CVE-2026-0999/")
    assert answer["is_complete"] is True and answer["not_checked"] == []


@pytest.mark.parametrize(
    "path", ["cves/CVE-2026-0999/", "software/?q=tool", "software/{}/servers/"]
)
def test_what_makes_an_answer_incomplete(packages, ask, path):
    Server.objects.get(name="web-3").delete()
    path = path.format(Component.objects.get(name="tool").pk)
    assert ask(path)["is_complete"] is True and ask(path)["old_servers"] == 0
    jobs = Job.objects.filter(server__name="web-1")
    jobs.update(unknown=[{"component": "tool", "reason": "x"}])
    answer = ask(path)
    assert answer["is_complete"] is False
    assert answer.get("undetermined_servers") == 1 or len(answer["undetermined"]) == 1
    jobs.update(unknown=[], started_at=timezone.now() - timedelta(days=9))
    answer = ask(path)
    assert answer["is_complete"] is False and answer["old_servers"] == 1


def test_without_any_comparison(add, ask):
    add("web-1", {})
    assert ask("cves/CVE-2026-0999/")["is_complete"] is False


def test_a_cve_that_could_not_be_compared(packages, ask):
    """Published after the last import, or not analyzed yet: no server can be excluded."""
    Server.objects.get(name="web-3").delete()
    answer = ask("cves/CVE-2026-0998/")
    assert answer["is_known"] is answer["is_complete"] is answer["has_products"] is False
    assert answer["is_exploited"] is None
    for cve, content in (("CVE-2026-0997", {"affected": []}), ("CVE-2026-0996", None)):
        publish(cve, content=content)
        answer = ask(f"cves/{cve}/")
        assert answer["is_known"] is True
        assert answer["is_complete"] is answer["has_products"] is False
    # A list without any name: nothing could be compared either.
    versions = [{"version": "n/a", "status": "affected"}]
    nobody = {"vendor": "n/a", "product": "n/a", "versions": versions}
    for number, affected in enumerate(([nobody], [{"vendor": "Example"}], [{}]), start=980):
        publish(f"CVE-2026-0{number}", content={"configurations": [], "affected": affected})
        answer = ask(f"cves/CVE-2026-0{number}/")
        assert answer["is_complete"] is answer["has_products"] is False, affected
    empty = {"configurations": [{"nodes": []}], "affected": []}
    publish("CVE-2026-0990", content=empty)
    assert ask("cves/CVE-2026-0990/")["is_complete"] is False
    publish("CVE-2026-0995", content={}, status="Rejected")
    assert ask("cves/CVE-2026-0995/")["is_complete"] is True


def test_an_inactive_component(packages, ask):
    """It is no longer searched for: its versions are the last ones that were seen."""
    Server.objects.get(name="web-3").delete()
    Component.objects.filter(name="other").update(is_active=False)
    key = Component.objects.get(name="other").pk
    answer = ask("cves/CVE-2026-0999/")
    assert answer["is_complete"] is False
    assert [row["component"] for row in answer["not_checked"]] == ["other"]
    answer = ask("software/?q=other")
    [row] = answer["results"]
    assert answer["is_complete"] is row["is_active"] is row["versions"][0]["is_complete"] is False
    answer = ask(f"software/{key}/servers/")
    assert answer["is_complete"] is answer["is_active"] is False
    assert ask("software/?q=tool")["is_complete"] is True


def test_software_added_after_the_collection(packages, ask):
    """No server was asked if it has it: "nobody has it" would be wrong."""
    Server.objects.get(name="web-3").delete()
    new = Component.objects.create(name="tool-new")
    for path in ("cves/CVE-2026-0999/", "software/?q=tool"):
        answer = ask(path)
        assert answer["outdated_servers"] == 2 and answer["is_complete"] is False
    install(Server.objects.get(name="web-1"), "tool-new", "1.0")
    answer = ask(f"software/{new.pk}/servers/")
    assert answer["is_complete"] is False
    assert [row["server"] for row in answer["undetermined"]] == ["web-1", "web-2"]
    Job.objects.update(started_at=timezone.now())
    assert ask(f"software/{new.pk}/servers/")["is_complete"] is True


def test_the_family_without_the_cves_that_have_no_fix(packages, ask, monkeypatch):
    Server.objects.get(name="web-3").delete()
    monkeypatch.setattr("api.search.is_only_fixed", lambda entry: True)
    answer = ask("cves/CVE-2026-0999/")
    assert answer["is_complete"] is False
    assert all(row["reasons"] == [ONLY_FIXED] for row in answer["not_checked"])


def test_old_rows(packages, ask):
    old = timezone.now() - timedelta(days=9)
    Job.objects.filter(server__name="web-1").update(started_at=old)
    key = Component.objects.get(name="tool").pk
    for path in ("cves/CVE-2026-0001/", f"software/{key}/servers/"):
        assert {row["server"]: row["is_old"] for row in ask(path)["results"]}["web-1"] is True
        assert {row["server"]: row["is_old"] for row in ask(path)["results"]}["web-2"] is False
    [row] = ask("software/?q=other")["results"]
    assert row["versions"][0]["is_complete"] is False


def test_the_fix_of_the_nvd(packages, ask, monkeypatch):
    given = advice.places

    def places(fleet, cve):
        found = given(fleet, cve)
        for item in found:
            item.fixed = "9.9"
        return found

    monkeypatch.setattr(advice, "places", places)
    rows = ask("cves/CVE-2026-0002/")["results"]
    assert "9.9" in {row["fixed_in"] for row in rows}


def test_the_order_does_not_change_between_two_pages(packages, add, ask):
    for number in range(120):
        values = {"origin": "package", "provider": "distribution"}
        source = {"source_package": "tool", "source_version": "1.0-1"}
        install(add(f"s-{number}", {}), "tool", "1.0-1", **values, **source)
    first = ask("cves/CVE-2026-0001/")
    keys = Installation.objects.order_by("?").values_list("pk", flat=True)[:50]
    for key in list(keys):
        Installation.objects.filter(pk=key).update(last_seen=timezone.now())
    second = ask("cves/CVE-2026-0001/?page=2")
    rows = first["results"] + second["results"]
    found = {(row["server"], row["component"]) for row in rows}
    assert len(found) == len(rows) == first["count"] > 120


def test_a_server_where_nothing_was_found(packages, add, ask):
    """Its collection succeeded, but nothing was compared: it never counts as "not concerned"."""
    Server.objects.get(name="web-3").delete()
    key = Component.objects.get(name="tool").pk
    paths = ("cves/CVE-2026-0999/", "software/?q=tool", f"software/{key}/servers/")
    assert all(ask(path)["is_complete"] for path in paths)
    add("empty", {})
    for path in paths:
        answer = ask(path)
        assert answer["empty_servers"] == 1 and answer["is_complete"] is False


def test_the_doubts_about_a_concerned_version(packages, ask):
    """The CVE is in the list, but old data can be wrong about it."""
    Server.objects.get(name="web-3").delete()
    answer = ask("cves/CVE-2026-0001/")
    assert answer["is_complete"] and {tuple(row["doubts"]) for row in answer["results"]} == {()}
    old = timezone.now() - timedelta(days=30)
    CheckedPackage.objects.filter(package="tool").update(dated_at=old, imported_at=old)
    answer = ask("cves/CVE-2026-0001/")
    assert answer["is_complete"] is False
    assert [row["component"] for row in answer["not_checked"]] == ["tool"]
    for row in answer["results"]:
        assert bool(row["doubts"]) == (row["component"] == "tool")
        assert row["action"].startswith("Update" if row["component"] == "tool" else "The dist")


def test_a_mark_that_nobody_verified_on_a_server(packages, ask):
    row = mark(Server.objects.get(name="web-1"), "other", "CVE-2026-0001")
    row.installations.add(
        Server.objects.get(name="web-1").installations.get(component__name="other")
    )
    found = {
        row["server"]: row["decision"]["is_verified"]
        for row in ask("cves/CVE-2026-0001/")["results"]
        if row["decision"]
    }
    assert found == {"web-1": True, "web-2": False}


def test_a_rejected_cve(add, ask):
    add("web-1", {})
    now = timezone.now()
    values = {"published_at": now, "modified_at": now, "status": "Rejected"}
    Vulnerability.objects.create(cve="CVE-2026-0500", **values)
    answer = ask("cves/CVE-2026-0500/")
    assert answer["is_known"] and answer["is_rejected"]


def test_software_by_name(packages, ask):
    answer = ask("software/?q=TOO")
    [row] = answer["results"]
    assert row["name"] == "tool" and row["servers"] == 3 and row["undetermined_servers"] == 0
    # Ubuntu was not compared, in the same version or not.
    assert sum(version["servers"] for version in row["versions"]) == 3
    assert not all(version["is_complete"] for version in row["versions"])
    assert [row["name"] for row in ask("software/")["results"]] == ["other", "tool"]
    CheckedPackage.objects.all().delete()
    [row] = ask("software/?q=other")["results"]
    assert row["versions"][0]["open_cves"] is None and not row["versions"][0]["is_complete"]


def test_software_that_nobody_looks_for(packages, ask):
    """It is perhaps not in the catalog: the answer never says that it is absent."""
    answer = ask("software/?q=nothing")
    assert answer["results"] == [] and answer["is_complete"] is False


def test_software_that_could_only_be_undetermined(add, ask):
    server = add("web-1", {})
    ghost = Component.objects.create(name="ghost")
    assert ask("software/?q=ghost")["results"] == []
    ask(f"software/{ghost.pk}/servers/", status=404)
    Job.objects.filter(server=server).update(unknown=[{"component": "ghost", "reason": "x"}])
    [row] = ask("software/?q=ghost")["results"]
    assert row["versions"] == [] and row["servers"] == 0 and row["undetermined_servers"] == 1
    answer = ask(f"software/{ghost.pk}/servers/")
    assert answer["results"] == [] and answer["is_complete"] is False
    assert [item["server"] for item in answer["undetermined"]] == ["web-1"]


def test_servers_of_a_version(add, ask, dates):
    for name, version in (("web-1", "8.4.1"), ("web-2", "8.40"), ("web-3", "latest")):
        add(name, {"tool": version})
    path = f"software/{Component.objects.get(name='tool').pk}/servers/"
    assert [row["server"] for row in ask(path)["results"]] == ["web-1", "web-2", "web-3"]
    answer = ask(f"{path}?version=8.4")
    assert [row["server"] for row in answer["results"]] == ["web-1"]
    assert answer["imprecise_versions"] == 1 and answer["is_complete"] is False
    assert answer["results"][0]["end_of_life"]["state"] and answer["results"][0]["version"]


def test_a_version_that_nobody_has(add, ask, dates):
    """A range or a prefix that was not understood never looks like "nobody has it"."""
    Component.objects.update(detection_changed_at=None)
    add("web-1", {"tool": "8.4.21"})
    path = f"software/{Component.objects.get(name='tool').pk}/servers/?version="
    for version in ("9.9", "%3D8.4.20", "%3D+9"):
        answer = ask(path + version)
        assert answer["count"] == 0 and answer["is_complete"] is True
        assert answer["is_version_found"] is False
    for version in ("8.4-8.6", "8.4%2B", "%3D8.4.x", "%3Dlatest"):
        answer = ask(path + version)
        assert answer["count"] == 0
        assert answer["is_complete"] is answer["is_version_found"] is False, version
    assert ask(path + "8.4")["is_version_found"] is True
    for version in ("8.4*", "%3D%3D8.4.21", "%3D8.4.*", "8.4,8.5", "8.4||8.5", "8.4%3E", "<9"):
        ask(path + version, status=400)


def test_a_version_that_does_not_start_with_a_digit(add, ask, dates):
    Component.objects.update(detection_changed_at=None)
    add("web-1", {"tool": "r58"})
    path = f"software/{Component.objects.get(name='tool').pk}/servers/?version="
    answer = ask(path + "58")
    assert answer["count"] == 0 and answer["imprecise_versions"] == 1
    assert answer["is_complete"] is False
    assert ask(path + "%3Dr58")["count"] == 1
    assert ask(path + "%3Dr60")["imprecise_versions"] == 0


def test_a_server_and_a_cve_say_the_same(packages, ask):
    """An inactive component, or a new one: never complete with one address only."""
    Server.objects.get(name="web-3").delete()
    path = f"servers/{Server.objects.get(name='web-1').pk}/cves/"
    assert ask(path)["is_complete"] is True
    Component.objects.filter(name="other").update(is_active=False)
    answer = ask(path)
    assert answer["is_complete"] is False
    assert [(row["component"], row["reasons"]) for row in answer["not_checked"]] == [
        ("other", [INACTIVE])
    ]
    Component.objects.update(is_active=True)
    new = Component.objects.create(name="tool-new")
    assert ask(path)["is_complete"] is False
    assert {row["is_outdated"] for row in ask("servers/")["results"]} == {True}
    # Nobody looks for an inactive one: it makes no collection late.
    Component.objects.filter(pk=new.pk).update(is_active=False)
    assert ask(path)["is_complete"] is ask("cves/CVE-2026-0999/")["is_complete"] is True


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("cves/CVE-2026-0001/?x=1", 400),
        ("cves/CVE-2026-0001/?page=9", 400),
        ("cves/cve-2026-0001/", 404),
        ("cves/CVE-2026-1/", 404),
        ("software/?name=tool", 400),
        ("software/?q=", 400),
        ("software/?page=0", 400),
        ("software/?q=%00", 400),
        (f"software/?q={'x' * 201}", 400),
        ("software/1/servers/?version==", 400),
        ("software/1/servers/?version=v1.0", 400),
        ("software/1/servers/?version=1.0.x", 400),
        ("software/1/servers/?version=%00", 400),
        ("software/999999/servers/", 404),
    ],
)
def test_wrong_questions(add, ask, path, status):
    """An ignored filter would give more than what was asked for."""
    add("web-1", {"tool": "1.0"})
    assert ask(path, status=status)["error"]


def test_only_read(add, ask):
    server = add("web-1", {"tool": "1.0"})
    key = server.installations.get().component_id
    for path in ("cves/CVE-2026-0001/", "software/", f"software/{key}/servers/"):
        ask(path, status=405, method="post")


def test_number_of_queries(packages, ask, add):
    """The same whatever the number of servers."""
    key = Component.objects.get(name="tool").pk
    paths = ("cves/CVE-2026-0001/", "software/?q=tool", f"software/{key}/servers/")

    def count():
        numbers = []
        for path in paths:
            with CaptureQueriesContext(connection) as queries:
                ask(path)
            numbers.append(len(queries))
        return numbers

    add("first", {"tool": "1.0"})  # compared with the NVD, unlike the packages
    before = count()
    for number in range(30):
        add(f"more-{number}", {"tool": "1.0"})
    after = count()
    assert all(now <= first for first, now in zip(before, after, strict=True))
