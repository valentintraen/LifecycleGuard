"""A server that was not asked, or never read, is told: 0 alone would be read as "none"."""

# Fixtures imported from the other tests:
# ruff: noqa: F401, F811

from datetime import timedelta

import pytest
from django.utils import timezone

from catalog.models import Component
from collect.models import Pin, PinReading
from dashboards.services import decommissioned_with
from discovery.models import SourceReading
from inventory.models import Server, Tag
from jobs.models import Job

from .test_boards import clean, get, panel
from .test_dashboards import add, dates, fleet, packages
from .test_export import ask

pytestmark = pytest.mark.django_db
NOT_ASKED = "Servers whose last collection did not look for this component: 2."
NOT_ALL = (
    "Servers collected before the last change of the catalog, where a new software was perhaps "
    "not looked for: 2."
)
NEVER = "Never collected: nothing is known about this server."


@pytest.fixture
def new(add):
    """A component added after the collection of two servers. Nobody looked for it."""
    for name in ("web-1", "web-2"):
        add(name, {"tool": "1.0"})
    return Component.objects.create(name="newtool")


def warnings(answer):
    return [line[-1] for line in answer[0]]


@pytest.mark.parametrize("page", ["/dashboards/places/", "/dashboards/eol/", "/cves/"])
def test_a_component_that_nobody_looked_for(new, admin_client, page):
    text = get(admin_client, f"{page}?component={new.pk}")
    assert NOT_ASKED in text
    for wrong in ("No installation matches", "No version matches", "No open CVE matches"):
        assert wrong not in text
    old = Component.objects.get(name="tool")
    assert "did not look for this component" not in get(admin_client, f"{page}?component={old.pk}")


@pytest.mark.parametrize(
    "page",
    ["/", "/software/", "/calendar/", "/cves/", "/dashboards/places/", "/dashboards/eol/"]
    + ["/cves/CVE-2026-0001/"],
)
def test_a_new_component_puts_every_list_in_doubt(new, admin_client, page):
    assert NOT_ALL in get(admin_client, page)
    Job.objects.update(started_at=timezone.now())  # collected again
    assert "last change of the catalog" not in get(admin_client, page)


def test_the_files_say_it_too(new, ask):
    for table in ("places", "end-of-life", "cves"):
        assert NOT_ASKED in warnings(ask(table, f"component={new.pk}")), table
        assert NOT_ALL in warnings(ask(table)), table
    for table in ("software", "calendar"):
        assert NOT_ALL in warnings(ask(table)), table
    for table in ("server", "history"):
        pk = Server.objects.get(name="web-1").pk
        assert any(
            "before the last change of the catalog" in line
            for line in warnings(ask(table, f"server={pk}"))
        ), table


@pytest.mark.parametrize(
    "page", ["/dashboards/server/?server={}", "/dashboards/history/?server={}", "/servers/{}/"]
)
def test_the_pages_of_a_server(new, add, admin_client, page):
    server = Server.objects.get(name="web-1")
    text = "Collected before the last change of the catalog: a new software was perhaps not"
    assert text in get(admin_client, page.format(server.pk))
    Job.objects.update(started_at=timezone.now())
    assert text not in get(admin_client, page.format(server.pk))
    never = add("never", {}, age=None)
    shown = get(admin_client, page.format(never.pk))
    assert "nothing is known about this server" in shown
    assert "Nothing was found on this server" not in shown and text not in shown


def test_no_version_of_a_server_never_read_is_not_zero(add, admin_client):
    server = add("never", {}, age=None)
    page = get(admin_client, f"/dashboards/server/?server={server.pk}")
    tile = page.split("<span>Versions</span>")[1].split("</li>")[0]
    assert "Unknown" in tile and "0" not in tile
    server = add("empty", {})
    page = get(admin_client, f"/dashboards/server/?server={server.pk}")
    assert "<strong>0</strong>" in page.split("<span>Versions</span>")[1].split("</li>")[0]


def test_an_absence_is_not_said_before_the_search(clean, admin_client):
    """No CVE was found on this server, but the new software can be there."""
    assert "No open CVE found" in panel(admin_client, clean)
    Component.objects.create(name="newtool")
    assert "not everything could be checked" in panel(admin_client, clean)
    context = admin_client.get("/").context
    assert not context["is_complete"]
    assert not any(item["cves"].is_known for item in context["worst"])


@pytest.mark.parametrize("page", ["/software/", "/dashboards/places/", "/dashboards/eol/"])
def test_without_any_collection(add, admin_client, page):
    text = "No collection has succeeded yet: nothing is known."
    assert text in get(admin_client, page)  # no server at all
    add("never", {}, age=None)
    assert text in get(admin_client, page)
    add("web-1", {})
    assert text not in get(admin_client, page)


def test_decommissioned_before_the_component_existed(new, admin_client):
    now = timezone.now()
    Server.objects.filter(name="web-1").update(decommissioned_at=now, decommissioned_by_name="a")
    page = get(admin_client, f"/software/{new.pk}/")
    assert "Decommissioned servers where it is not known: 1" in page


# The pins of one server


def test_the_pins_of_the_chosen_server(add, admin_client, ask):
    now = timezone.now()
    read, never = add("read", {}), add("never-read", {})
    PinReading.objects.create(server=read, state="read", checked_at=now, read_at=now)
    Pin.objects.create(server=read, package="tool", pin="version 1", file="x")
    readings = admin_client.get(f"/dashboards/pins/?server={read.pk}").context["readings"]
    assert (readings["read"], readings["servers"], readings["never"]) == (1, 1, 0)
    response = admin_client.get(f"/dashboards/pins/?server={never.pk}")
    page, readings = response.content.decode(), response.context["readings"]
    assert (readings["read"], readings["servers"], readings["never"]) == (0, 0, 1)
    assert "The pins of never-read were never read: they are not known." in page
    tile = page.split("<span>Pins</span>")[1].split("</li>")[0]
    assert "Unknown" in tile and "0" not in tile


# The number of the versions of a server does not follow the filter


def test_the_tile_counts_every_version(add, admin_client):
    server = add("web-1", {"tool": "1.0", "other": "2.0"})
    page = get(admin_client, f"/dashboards/server/?server={server.pk}&q=tool")
    tile = page.split("<span>Versions</span>")[1].split("</li>")[0]
    assert "<strong>2</strong>" in tile and "1 displayed by the filter" in tile
    page = get(admin_client, f"/dashboards/server/?server={server.pk}")
    assert "displayed by the filter" not in page


# Suggestions


def test_nothing_was_looked_for_yet(add, admin_client):
    wrong = "a component watches everything that was found"
    page = get(admin_client, "/suggestions/")
    assert wrong not in page and "Nothing was read on any server yet" in page
    server, now = add("web-1", {}), timezone.now()
    SourceReading.objects.create(server=server, source="packages", checked_at=now, read_at=now)
    page = get(admin_client, "/suggestions/")
    assert wrong in page and "Nothing was read on any server yet" not in page


@pytest.mark.parametrize("page", ["/dashboards/places/", "/dashboards/eol/", "/cves/"])
def test_an_inactive_component_is_not_absent(add, admin_client, ask, page):
    """Nobody looks for it."""
    add("web-1", {"tool": "1.0"})
    off = Component.objects.create(name="fictional", is_active=False)
    text = get(admin_client, f"{page}?component={off.pk}")
    assert "This component is inactive" in text
    for wrong in ("No installation matches", "No version matches", "No open CVE matches"):
        assert wrong not in text
    assert any("is inactive" in line for line in warnings(ask("places", f"component={off.pk}")))


@pytest.mark.parametrize("page", ["/software/", "/dashboards/places/", "/dashboards/eol/"])
def test_a_tag_without_server_is_not_a_failure(add, admin_client, page):
    add("web-1", {"tool": "1.0"})
    tag = Tag.objects.create(name="Empty")
    assert "No collection has succeeded" not in get(admin_client, f"{page}?tag={tag.pk}")


def test_a_decommissioned_server_that_was_not_asked_may_have_a_cve(packages):
    keep = Server.objects.get(name="web-1")
    keep.installations.exclude(component__name="tool").delete()
    values = {"decommissioned_at": timezone.now(), "decommissioned_by_name": "a"}
    Server.objects.filter(pk=keep.pk).update(**values)
    assert decommissioned_with("CVE-2020-0001") == ([], 0)
    Component.objects.create(name="newtool")
    assert decommissioned_with("CVE-2020-0001") == ([], 1)


def test_an_inactive_component_is_never_complete(packages, admin_client, ask):
    """Compared without any result, then no longer searched for: its version is perhaps another."""
    packages.findings.all().delete()
    Server.objects.get(name="web-3").delete()  # not compared
    assert "No open CVE found" in get(admin_client, "/software/")
    assert "No open CVE matches" in get(admin_client, "/cves/")
    Component.objects.update(is_active=False)
    server = Server.objects.get(name="web-1")
    for page in ("/software/", "/dashboards/places/", f"/dashboards/server/?server={server.pk}"):
        text = get(admin_client, page)
        assert "This component is inactive" in text and "No open CVE found" not in text, page
    assert "No open CVE matches" not in get(admin_client, "/cves/")
    assert "No open CVE in the versions" not in get(admin_client, "/")
