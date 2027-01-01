"""Home page, state of the servers, versions in use (DSH-1 to DSH-3, DSH-6, DSH-7, UX-4)."""

import re
from datetime import timedelta

import pytest
from django.utils import timezone

from accounts.roles import Role
from catalog.models import Component
from dashboards import fleet as fleet_module
from dashboards.fleet import Fleet
from dashboards.rules import STATES, doubts, is_late, server_state
from inventory.forms import ServerFilterForm
from inventory.models import Server, Tag
from jobs.models import Job
from lifecycle.models import ManualDate, ProductMatch
from lifecycle.services import waiting
from lifecycle.state import State
from matching import services as matching
from nvd.models import Vulnerability
from scores.models import Epss
from vulns import rules as vulns
from vulns.models import CheckedPackage
from vulns.rules import RULES

from .test_eol_server import product

NOW = timezone.now()
ENDED, ENDING, UNKNOWN, SUPPORTED = STATES.values()


# Rules


@pytest.mark.parametrize(
    ("states", "is_known", "expected"),
    [
        ([ENDED, UNKNOWN], True, ENDED),  # DSH-6
        ([SUPPORTED, ENDED, ENDING], True, ENDED),
        ([ENDING, UNKNOWN], True, ENDING),
        ([SUPPORTED, UNKNOWN], True, UNKNOWN),
        ([SUPPORTED], True, SUPPORTED),
        ([], True, UNKNOWN),  # nothing found is not "supported"
        ([SUPPORTED], False, UNKNOWN),
        ([], False, UNKNOWN),
    ],
)
def test_state_of_a_server(states, is_known, expected):
    assert server_state(states, is_known) == expected


@pytest.mark.parametrize(
    ("age", "is_suspended", "expected"),
    [
        (timedelta(days=3), False, False),
        (timedelta(days=3, seconds=1), False, True),
        (None, False, True),
        (None, True, False),  # suspended by a person: nobody expects a collection
        (timedelta(days=30), True, False),
    ],
)
def test_late_server(age, is_suspended, expected):
    assert is_late(age and NOW - age, is_suspended, NOW) == expected


def test_the_filter_of_the_servers_knows_every_state():
    choices = dict(ServerFilterForm.base_fields["state"].choices)
    assert {key: choices[key] for key in STATES} == {key: str(v) for key, v in STATES.items()}
    assert set(State) == set(STATES.values())


# Pages


@pytest.fixture
def add(db):
    """add("web-1", {"tool": "1.0"}) is a server collected now, with these versions."""

    def do(name, versions, age=timedelta(0), **fields):
        values = {"address": "192.0.2.1", "release": "debian:trixie"} | fields
        server = Server.objects.create(name=name, **values)
        now = timezone.now()
        if age is not None:
            status = {"status": "done", "started_at": now - age, "finished_at": now - age}
            Job.objects.create(type="collect", server=server, **status)
        for component, version in versions.items():
            install(server, component, version)
        return server

    return do


def install(server, component, version, **fields):
    old = timezone.now() - timedelta(days=60)
    values = {"origin": "docker", "name": component, "first_seen": old, "last_seen": old}
    return server.installations.create(
        # Its detection did not change since the collection: else, nobody looked for it.
        component=Component.objects.get_or_create(
            name=component, defaults={"detection_changed_at": None}
        )[0],
        version=version,
        full_version=version,
        **values | fields,
    )


@pytest.fixture
def dates(db):
    """The component "tool": 1 is over, 2 ends soon, 3 is supported, 4 is not published."""
    today = timezone.now().date()
    days = {"1": -10, "2": 30, "3": 900}
    cycles = [(name, today + timedelta(days=number)) for name, number in days.items()]
    ProductMatch.objects.create(
        component=Component.objects.get_or_create(name="tool")[0],
        product=product("tool", "Tool", *cycles),
    )


@pytest.fixture
def fleet(add, dates):
    add("ended", {"tool": "1.5", "other": "9"})  # and an unknown one
    add("ending", {"tool": "2.0"})
    add("supported", {"tool": "3.1"})
    add("supported-2", {"tool": "3.1"})
    add("not-published", {"tool": "4.0"})
    add("empty", {})
    add("never", {}, age=None)
    add("late", {"tool": "3.1"}, age=timedelta(days=4))
    add("late-suspended", {"tool": "2.0"}, age=timedelta(days=4), is_suspended=True)


def links(page):
    """{address: number displayed in the link} of the home page."""
    found = re.findall(r'<a href="(/(?:servers|software|changes)/[^"]*)"[^>]*>([^<]*?)</a>', page)
    return {url: int(n[0]) for url, text in found if (n := re.findall(r"\d+", text))}


def listed(client, url):
    return client.get(url).context["page"].paginator.count


def test_totals_equal_the_filtered_lists(fleet, admin_client):
    found = links(admin_client.get("/").content.decode())
    assert [found[f"/servers/?state={key}"] for key in STATES] == [1, 2, 3, 3]
    assert found["/servers/?state=partly"] == 4 and found["/servers/?seen=late"] == 2
    assert found["/software/?state=ended"] == 1 and found["/software/?state=supported"] == 1
    assert found["/servers/"] == 9 and found["/software/"] == 5
    assert found["/software/?cves=unchecked"] == 5
    for url, number in found.items():
        assert listed(admin_client, url) == number, url


def test_an_end_of_life_and_an_unknown_version(fleet, admin_client):
    server = Server.objects.get(name="ended")
    page = admin_client.get("/servers/?state=ended").content.decode()
    assert "1 version with an unknown state" in page
    assert "1 version with an unknown state" in (
        admin_client.get(f"/servers/{server.pk}/").content.decode()
    )


def test_a_server_that_was_never_collected_is_unknown(fleet, admin_client):
    server = Server.objects.get(name="never")
    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert "Never collected" in page and "nothing is known about it" in page
    page = admin_client.get("/servers/?seen=late&state=unknown").content.decode()
    assert ">never</a>" in page and ">late</a>" not in page


def test_a_failed_collection_does_not_make_a_server_recent(fleet, admin_client):
    server = Server.objects.get(name="late")
    now = timezone.now()
    Job.objects.create(type="collect", server=server, status="failed", started_at=now)
    Server.objects.filter(pk=server.pk).update(last_contact=now)
    assert "Not collected for more than 3 days" in (
        admin_client.get(f"/servers/{server.pk}/").content.decode()
    )


def test_collecting_what_the_filter_selects(fleet, admin_client):
    page = admin_client.get("/servers/?state=ending").content.decode()
    assert "Collect all 2 matching the filter" in page
    admin_client.post("/servers/collect/?state=ending", {"action": "all"})
    jobs = Job.objects.filter(type="collect", status="queued")
    assert [job.server.name for job in jobs] == ["ending"]  # the other one is suspended


def test_filters_of_the_versions(fleet, admin_client):
    web = Tag.objects.create(name="Web")
    web.servers.set(Server.objects.filter(name__in=["ended", "supported"]))
    for query, number in (
        (f"tag={web.pk}", 3),
        (f"tag={web.pk}&state=supported", 1),
        ("q=TOO", 4),
        ("q=tool&state=ended", 1),
        ("q=missing", 0),
        ("state=wrong", 5),  # ignored, and signalled
    ):
        assert listed(admin_client, f"/software/?{query}") == number, query


def test_the_system_decides_for_its_packages(add, dates, admin_client):
    """The same version has two states, and the filter by component still knows the system."""
    system = Component.objects.create(name="debian")
    today = timezone.now().date()
    cycles = [("12", today - timedelta(days=5)), ("13", today + timedelta(days=900))]
    ProductMatch.objects.create(component=system, product=product("debian", "Debian", *cycles))
    for name, version in (("old", "12.1"), ("new", "13.1"), ("none", None)):
        server = add(name, {"debian": version} if version else {})
        install(server, "tool", "3.1", origin="package", provider="distribution")
    tool = Component.objects.get(name="tool")
    page = admin_client.get(f"/software/{tool.pk}/")
    states = {item["server"].name: item["eol"].state for item in page.context["page"]}
    assert states == {"old": ENDED, "new": SUPPORTED, "none": UNKNOWN}
    assert len(page.context["versions"]) == 3 and page.context["page"].paginator.count == 3


def test_same_states_as_the_page_of_a_server(fleet, admin_client):
    for server, row in Fleet().servers.items():
        page = admin_client.get(f"/servers/{server}/")
        assert sorted(item.eol.state for item in page.context["current"]) == sorted(
            row.states.elements()
        )


# CVEs


def not_exploited(cve):
    """The NVD has it, and says that nobody is known to use it."""
    now = timezone.now()
    values = {"published_at": now, "modified_at": now}
    Vulnerability.objects.create(cve=cve, content={"scores": []}, **values)


@pytest.fixture
def packages(add):
    """Two servers with the same package, and one whose package is not compared."""
    now = timezone.now()
    for name in ("web-1", "web-2"):
        values = {"origin": "package", "provider": "distribution"}
        source = {"source_package": "tool", "source_version": "1.0-1"}
        install(add(name, {}), "tool", "1.0-1", **values, **source)
    install(
        add("web-3", {}, release="ubuntu:24.04"),
        "tool",
        "1.0-1",
        origin="package",
        provider="distribution",
    )
    checked = CheckedPackage.objects.create(
        release="debian:trixie",
        package="tool",
        version="1.0-1",
        seen_at=now,
        imported_at=now,
        dated_at=now,
        rules=RULES,
    )
    old = now - timedelta(days=2)
    for number, (is_minor, date) in enumerate(((False, old), (False, now), (True, now)), 1):
        checked.findings.create(
            cve=f"CVE-2026-000{number}", kind="open", is_minor=is_minor, opened_at=date
        )
    not_exploited("CVE-2026-0003")
    Epss.objects.create(cve="CVE-2026-0001", score=0.5, percentile=0.99)
    return checked


def test_each_cve_is_counted_once(packages, admin_client):
    page = admin_client.get("/")
    assert page.context["priorities"] == [
        ("P1 urgent", 1, True, "1"),
        ("Not scored", 1, False, "none"),
    ]
    assert page.context["new_cves"] == 1 and page.context["unchecked"] == 1
    assert "1 version not checked, or not completely" in page.content.decode()
    assert listed(admin_client, "/software/?cves=1") == 1
    assert listed(admin_client, "/software/?cves=4") == 0
    assert listed(admin_client, "/software/?cves=none") == 1
    assert "Not checked</strong> on 1 server" in admin_client.get("/software/").content.decode()


def test_nothing_checked_is_never_no_cve(fleet, admin_client):
    page = admin_client.get("/").content.decode()
    assert "No open CVE" not in page and "not everything could be checked" in page
    Server.objects.all().delete()
    page = admin_client.get("/").content.decode()
    assert "No open CVE" not in page and "Unknown</strong>: no open CVE" in page


SAME = {"dated_at": NOW, "is_checked": True}


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        (vulns.Summary(**SAME), None),
        (vulns.Summary(**SAME, fixed=2), None),
        (vulns.Summary(False, "No data."), "No data."),
        (vulns.Summary(False), "Not checked."),
        (vulns.Summary(**SAME, reason="Checked again soon."), "Checked again soon."),
        (vulns.Summary(**SAME, is_partial=True), "Some updates are missing"),
        (vulns.Summary(**SAME, is_old=True), "is old"),
        (matching.Summary(**SAME), None),
        (matching.Summary(**SAME, unreadable=3), "could not be read: 3"),
        (matching.Summary(**SAME, to_decide="A name."), "To decide: A name."),
        (matching.Summary(**SAME, included="Code of x."), "Code of x."),
        (matching.Summary(False), "Not checked."),
        (matching.Summary(False, to_decide="A name.", is_compared=True), "To decide: A name."),
        (matching.Summary(False, included="Code of x.", is_compared=True), "Code of x."),
    ],
)
def test_why_a_cve_can_still_be_there(result, expected):
    found = doubts(result)
    assert found == [] if expected is None else (len(found) == 1 and expected in found[0])


def pages(client):
    """The three pages that say something about the CVEs of a version."""
    component = Component.objects.get(name="tool")
    urls = "/", "/software/", f"/software/{component.pk}/"
    return [client.get(url).content.decode() for url in urls]


@pytest.fixture
def alone(packages):
    """Only the versions that are compared, on two servers."""
    Server.objects.get(name="web-3").delete()
    return packages


def test_nothing_found_is_said_when_it_is_true(alone, admin_client):
    alone.findings.all().delete()
    for page in pages(admin_client):
        assert "No open CVE" in page and "<strong>Unknown</strong>:" not in page


@pytest.mark.parametrize("field", ["dated_at", "rules"])
def test_a_doubt_is_never_no_open_cve(alone, admin_client, field):
    """Old data, or data compared with other rules."""
    alone.findings.all().delete()
    value = {"dated_at": NOW - timedelta(days=10), "rules": RULES - 1}[field]
    CheckedPackage.objects.update(**{field: value})
    for page in pages(admin_client):
        assert "No open CVE" not in page
    assert listed(admin_client, "/software/?cves=unchecked") == 1


def test_unreadable_cves_are_never_no_open_cve(alone, admin_client, monkeypatch):
    alone.findings.all().delete()

    def summaries_of(items):
        return [matching.Summary(True, dated_at=NOW, unreadable=2) for _ in items]

    monkeypatch.setattr(matching, "summaries_of", summaries_of)
    for page in pages(admin_client):
        assert "No open CVE" not in page
    home, listing, detail = pages(admin_client)
    assert "not checked, or not completely" in home
    assert "could not be read: 2" in listing and "could not be read: 2" in detail


def test_unimportant_and_marked_cves_are_told_apart(alone, admin_client):
    alone.findings.exclude(is_minor=True).delete()
    _, listing, detail = pages(admin_client)
    for page in (listing, detail):
        assert "1 unimportant" in page and "No other CVE found" in page
        assert "No open CVE found" not in page


def test_a_component_that_could_not_be_determined(fleet, admin_client):
    Component.objects.update(detection_changed_at=None)  # before the collections
    server = Server.objects.get(name="supported")
    Job.objects.filter(server=server).update(unknown=[{"component": "other", "reason": "Refused."}])
    row = Fleet().servers[server.pk]
    assert row.state == UNKNOWN and row.has_unknown
    assert ">supported</a>" in admin_client.get("/servers/?state=unknown").content.decode()
    assert "1 component not determined" in (
        admin_client.get(f"/servers/{server.pk}/").content.decode()
    )
    other = Component.objects.get(name="other")
    page = admin_client.get(f"/software/{other.pk}/").content.decode()
    assert "Servers where it is not known: 2" in page  # and the one that was never collected
    assert "could not be determined by the last collection" in page


def test_an_exploited_cve_is_told_everywhere(packages, admin_client):
    content = {"exploited": "2026-12-20", "scores": []}
    values = {"published_at": NOW, "modified_at": NOW, "content": content}
    Vulnerability.objects.create(cve="CVE-2026-0002", **values)
    for page in pages(admin_client):
        assert re.search(r"1 (open CVE(</a>)? )?known to be exploited", page)


def test_old_collections_are_told_beside_the_versions(add, dates, admin_client):
    add("late", {"tool": "3.1"}, age=timedelta(days=4))
    add("late-suspended", {"tool": "3.1"}, age=timedelta(days=4), is_suspended=True)
    _, listing, detail = pages(admin_client)
    assert "2 not collected for more than 3 days" in listing
    assert detail.count("Not collected for more than 3 days: it may have changed") == 2
    Job.objects.update(started_at=timezone.now())
    _, listing, detail = pages(admin_client)
    assert "for more than 3 days" not in listing + detail


ALL_FIELDS = ["component_id", "origin", "name", "version", "full_version"]
ALL_FIELDS += ["source_package", "source_version", "provider", "repository"]


def test_former_results_of_an_unchecked_version_are_not_counted(alone, admin_client, monkeypatch):
    def summaries(release, rows):
        return [vulns.Summary(False, "Not now.") for _ in rows]

    monkeypatch.setattr(fleet_module.vulns, "summaries", summaries)
    assert [entry.found for entry in Fleet().checked] == [{}]
    for page in pages(admin_client):
        assert "P1 urgent" not in page.split("CVEs</h2>")[-1].split("<tbody")[-1]


@pytest.mark.parametrize("field", ALL_FIELDS)
def test_every_field_that_the_rules_read_is_read(add, field):
    row = install(add("web-1", {}, release="rocky:9"), "tool", "1.0-1", origin="package")
    values = {"source_package": "a", "source_version": "b", "provider": "other", "repository": "c"}
    type(row).objects.filter(pk=row.pk).update(**values)
    row.refresh_from_db()
    [entry] = Fleet().entries
    assert getattr(entry.row, field) == getattr(row, field)


def test_same_doubts_as_the_page_of_a_server(packages, fleet, admin_client):
    """What one page cannot tell, the other never says that nothing was found."""
    installed = type(Server.objects.get(name="web-1").installations.first()).objects
    checked = {key: entry.cves.is_checked for entry in Fleet().checked for key in entry.servers}
    for server in Server.objects.exclude(installations=None):
        page = admin_client.get(f"/servers/{server.pk}/")
        for item in page.context["current"]:
            if item.component.name == "tool":
                assert item.cves.is_checked == checked[server.pk]
        for component in installed.filter(server=server).values_list("component", flat=True):
            detail = admin_client.get(f"/software/{component}/")
            [row] = [row for row in detail.context["page"] if row["server"] == server]
            text = detail.content.decode().split(f">{server.name}</a>")[-1].split("</tr>")[0]
            assert ("Not checked" in text) == (not row["entry"].cves.is_checked)
            assert "No open CVE found" not in text or not row["entry"].reasons


def test_a_date_for_another_version_does_not_decide(add, admin_client):
    server = add("web-1", {"acme": "2.0"})
    component = server.installations.get().component
    values = {"eol_date": NOW.date(), "author": "bob", "entered_at": NOW}
    ManualDate.objects.create(component=component, version="1.0", **values)
    assert waiting() == {component.pk}
    ManualDate.objects.create(component=component, version="2", **values)
    assert waiting() == set()


# Last 24 hours


def test_changes_of_the_last_24_hours(add, admin_client):
    now, server = timezone.now(), add("web-1", {"tool": "1.0"})
    install(server, "new", "2.0", first_seen=now - timedelta(hours=23))
    install(server, "gone", "3.0", ended_at=now - timedelta(hours=1))
    install(server, "older", "4.0", ended_at=now - timedelta(hours=25))
    page = admin_client.get("/changes/").content.decode()
    assert "2 changes" in page and page.index(">gone<") < page.index(">new<")
    assert "Seen for the first time" in page and "No longer installed" in page
    assert ">older<" not in page and ">tool<" not in page
    page = admin_client.get("/changes/?days=30").content.decode()
    assert "4 changes" not in page and "3 changes" in page and ">older<" in page
    tag = Tag.objects.create(name="Other")
    assert ">gone<" not in admin_client.get(f"/changes/?days=30&tag={tag.pk}").content.decode()
    assert links(admin_client.get("/").content.decode())["/changes/"] == 2


# Decisions


@pytest.mark.parametrize(
    ("role", "expected"),
    [
        (Role.VIEWER, []),
        (Role.MANAGER, []),
        (Role.ADMIN, ["host_key_list", "eol_list"]),
    ],
)
def test_what_waits_for_a_person(fleet, client, make_user, role, expected):
    Server.objects.filter(name="never").update(pending_host_key="ssh-ed25519 AAAA")
    client.force_login(make_user("visitor", role))
    page = client.get("/")
    assert [row[2] for row in page.context["waiting"]] == expected
    assert ("Waiting for your decision" in page.content.decode()) == bool(expected)
    if role == Role.ADMIN:
        text = "Components without a chosen product for their end-of-life dates: 1"
        assert text in page.content.decode()
        assert len(client.get("/eol/?show=waiting").context["rows"]) == 1  # "other"


def test_unknown_component(admin_client):
    assert admin_client.get("/software/999/").status_code == 404
    unused = Component.objects.create(name="unused")
    page = admin_client.get(f"/software/{unused.pk}/").content.decode()
    assert "No collection found this component" in page
    assert "Servers where it is not known" not in page
    Server.objects.create(name="web-9", address="192.0.2.9")
    page = admin_client.get(f"/software/{unused.pk}/").content.decode()
    assert "Servers where it is not known: 1" in page and "never collected" in page


def test_numbers_of_queries_do_not_depend_on_the_servers(
    fleet, admin_client, django_assert_max_num_queries
):
    for url in ("/", "/software/", "/servers/?state=ended"):
        with django_assert_max_num_queries(50):
            admin_client.get(url)
