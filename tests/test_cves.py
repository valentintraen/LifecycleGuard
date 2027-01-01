"""List of the CVEs, page of a CVE and calendar (DSH-4, DSH-5, CVE-14)."""

# Fixtures imported from the other tests:
# ruff: noqa: F401, F811

import re
from datetime import timedelta

import pytest
from django.urls import NoReverseMatch, reverse
from django.utils import timezone

from catalog.models import Component
from dashboards import fleet as fleet_module
from dashboards.rules import action, is_version, may_be_version, nvd_page, severity
from exemptions.services import LABELS
from inventory.models import Server, Tag
from jobs.models import Job
from jobs.services import call_all
from lifecycle.models import Cycle
from matching import compare
from matching import services as matching
from matching.models import Decision
from nvd.models import Vulnerability
from scores.models import Epss, EpssFile
from vulns.models import CheckedPackage
from vulns.rules import RULES, Summary

from .nvd_files import cve
from .test_dashboards import add, dates, fleet, listed, not_exploited
from .test_dashboards import install as put
from .test_exemptions import AFFECTED, AUTHOR, REVIEW, mark, tool
from .test_matching import TOOL, author, cpe, data, decide, install, nvd, publish
from .test_nvd_import import clock, imported, site, work

pytestmark = pytest.mark.django_db
NOW = timezone.now()


# Rules


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (None, "unknown"),  # never "none"
        (0.0, "none"),
        (0.1, "low"),
        (3.9, "low"),
        (4.0, "medium"),
        (6.9, "medium"),
        (7.0, "high"),
        (8.9, "high"),
        (9.0, "critical"),
        (10.0, "critical"),
    ],
)
def test_severity(score, expected):
    assert severity(score) == expected


def test_every_result_has_an_action():
    for field in LABELS:
        assert action(field) and action(field, "1.4", "No range.")
    assert "1.4" in action("fixed", "1.4") and "1.4" in action("affected", "1.4")
    assert "is not determined" in action("author")
    assert "may have ported" in action("affected", "1.4", is_uncertain=True)
    assert "No range." in action("review", "", "No range.")


# The packages of the distributions


@pytest.fixture
def packages(add):
    """CVE-…1 on two servers and two packages, …2 without a fix, …3 unimportant."""
    ubuntu = add("web-3", {}, release="ubuntu:24.04")
    names = {"origin": "package", "provider": "distribution"}
    put(ubuntu, "tool", "1.0-1", **names, source_package="tool", source_version="1.0-1")
    for server in (add("web-1", {}), add("web-2", {})):
        for name in ("tool", "other"):
            put(server, name, "1.0-1", **names, source_package=name, source_version="1.0-1")
    now, old = timezone.now(), timezone.now() - timedelta(days=2)
    values = {"release": "debian:trixie", "version": "1.0-1", "rules": RULES}
    seen = {"seen_at": now, "imported_at": now, "dated_at": now}
    rows = [CheckedPackage.objects.create(package=n, **values, **seen) for n in ("tool", "other")]
    for row, number, fields in (
        (rows[0], 1, {"kind": "fixed", "fixed_version": "1.0-2", "opened_at": old}),
        (rows[1], 1, {"kind": "open", "opened_at": now}),
        (rows[1], 2, {"kind": "open", "opened_at": old}),
        (rows[0], 3, {"kind": "open", "opened_at": now, "is_minor": True}),
    ):
        row.findings.create(cve=f"CVE-2026-000{number}", **{"is_minor": False} | fields)
    not_exploited("CVE-2026-0003")
    Epss.objects.create(cve="CVE-2026-0001", score=0.5, percentile=0.99)
    return rows


def shown(client, query=""):
    page = client.get(f"/cves/{query}")
    return [row.cve[-1] for row in page.context["page"]]


def test_filters_can_be_combined(packages, admin_client):
    web = Tag.objects.create(name="Web")
    web.servers.set(Server.objects.filter(name="web-3"))
    tool, other = (Component.objects.get(name=name).pk for name in ("tool", "other"))
    for query, expected in (
        ("", ["1", "2"]),  # P1 first; the unimportant one is not counted
        ("?priority=1", ["1"]),
        ("?priority=none", ["2"]),
        ("?priority=4", []),
        ("?severity=unknown", ["1", "2"]),
        ("?severity=critical", []),
        (f"?component={tool}", ["1"]),
        (f"?component={other}", ["1", "2"]),
        (f"?component={other}&priority=none", ["2"]),
        (f"?tag={web.pk}", []),
        ("?q=cve-2026-0002", ["2"]),
        ("?q=0001&priority=none", []),
        ("?since=24h", ["1"]),  # new on one of the versions
        ("?priority=wrong", ["1", "2"]),  # ignored, and signalled
        ("?component=999", ["1", "2"]),
    ):
        assert shown(admin_client, query) == expected, query


@pytest.mark.parametrize(
    ("text", "wanted", "expected"),
    [
        ("8.4.21-22", "8.4", True),
        ("8.4", "8.4", True),
        ("8.40.1", "8.4", False),
        ("8.4.21", "8.4.2", False),
        ("8.4.21", "=8.4", False),
        ("8.4", "= 8.4", True),
        ("1.1.1k", "1.1.1", True),
        ("1.1.1K", "1.1.1k", True),
        ("8.4", "8.4.21", False),
        ("8.4.21", "8.4.", True),
        ("18.4", "8.4", False),
    ],
)
def test_filter_of_a_version(text, wanted, expected):
    assert is_version(text, wanted) == expected


def test_cves_of_a_version(packages, admin_client):
    tool = Component.objects.get(name="tool")
    for query, expected in (
        ("?version=1.0", ["1", "2"]),
        ("?version=%3D1.0-1", ["1", "2"]),
        ("?version=%3D1.0", []),
        ("?version=2", []),
        (f"?component={tool.pk}&version=1.0", ["1"]),
    ):
        assert shown(admin_client, query) == expected, query
    page = admin_client.get("/cves/?version=2").content.decode()
    assert "nothing was compared" in page and "No open CVE" not in page
    page = admin_client.get(f"/cves/?component={tool.pk}").content.decode()
    assert '<option value="=1.0-1"></option>' in page
    page = admin_client.get(f"/software/{tool.pk}/").content.decode()
    link = f"/cves/?component={tool.pk}&amp;version=%3D1.0-1"
    assert f'href="{link}"' in page
    assert shown(admin_client, link.removeprefix("/cves/").replace("&amp;", "&")) == ["1"]


@pytest.mark.parametrize(
    ("text", "wanted", "expected"),
    [
        ("1.2", "1.2.9", True),
        ("1.2", "=1.2.9", True),
        ("latest", "8.4", True),
        ("1.2", "1.20", False),
        ("1.2.9", "1.2", False),  # selected
        ("1.2.9", "=1.2", False),
        ("1.3", "1.2.9", False),
        ("v1.2.9", "1.2", True),  # another way to write it, perhaps
        ("r58", "=58", True),
        ("r58", "=r60", False),
    ],
)
def test_versions_that_are_perhaps_the_one_of_the_filter(text, wanted, expected):
    assert may_be_version(text, wanted) == expected


def test_the_filter_tells_the_versions_that_are_not_precise(packages, admin_client):
    server = Server.objects.get(name="web-3")
    server.installations.update(version="1", full_version="1")
    page = admin_client.get("/cves/?version=1.0").content.decode()
    assert "not precise enough" in page
    assert "not precise enough" not in admin_client.get("/cves/").content.decode()


def test_the_longest_version_can_be_a_filter(packages, admin_client):
    page = admin_client.get("/cves/?version=%3D" + "1" * 255).content.decode()
    assert "Ensure this value" not in page and "nothing was compared" in page


def test_the_gaps_are_those_of_the_version(packages, admin_client):
    """Nothing compares ubuntu:24.04. The filter never hides that a version is not compared."""
    server = Server.objects.get(name="web-3")
    server.installations.update(version="7.0", full_version="7.0-1")
    page = admin_client.get("/cves/?version=7").content.decode()
    assert "not checked, or not completely" in page and "No open CVE" not in page


def test_exploited_cves(packages, admin_client):
    content = {"exploited": "2026-12-20", "scores": [], "configurations": []}
    values = {"published_at": NOW, "modified_at": NOW, "content": content}
    Vulnerability.objects.create(cve="CVE-2026-0002", **values)
    assert shown(admin_client, "?exploited=yes") == ["2"]
    page = admin_client.get("/").content.decode()
    assert '?exploited=yes">1 open CVE</a> known to be exploited' in page
    assert "Known to be exploited" in admin_client.get("/cves/CVE-2026-0002/").content.decode()


def test_filters_stay_in_the_pages(packages, admin_client):
    values = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    for number in range(60):
        packages[0].findings.create(cve=f"CVE-2025-{number:04}", **values)
    page = admin_client.get("/cves/?priority=none&since=24h").content.decode()
    assert "?priority=none&amp;since=24h&amp;page=2" in page
    assert "60 open CVEs" in page


def test_the_home_page_opens_the_same_lists(packages, admin_client):
    page = admin_client.get("/").content.decode()
    urls = re.findall(r'<a href="(/cves/\?[^"]+)"[^>]*>\D*?(\d+)', page)
    assert {url for url, _ in urls} == {
        "/cves/?priority=1",
        "/cves/?priority=none",
        "/cves/?severity=unknown",
        "/cves/?since=24h",
    }
    for url, number in urls:
        assert listed(admin_client, url) == int(number), url


def test_the_list_says_what_is_not_checked(packages, admin_client):
    page = admin_client.get("/cves/?priority=4").content.decode()
    assert "Some versions are not checked" in page and "No open CVE matches" not in page
    Server.objects.get(name="web-3").delete()
    page = admin_client.get("/cves/?priority=4").content.decode()
    assert "No open CVE matches" in page and "Some CVEs can be missing" not in page


def test_an_empty_list_is_not_an_answer_when_nothing_is_known(packages, admin_client):
    Server.objects.get(name="web-3").delete()
    tool = Component.objects.get(name="tool")
    never = Server.objects.create(name="never", address="192.0.2.9")
    tag = Tag.objects.create(name="New")
    tag.servers.add(never)
    page = admin_client.get(f"/cves/?tag={tag.pk}").content.decode()
    assert "No open CVE matches" not in page and "nothing was compared" in page
    assert "Servers never collected, or not for more than 3 days: 1" in page
    never.delete()
    query = f"/cves/?component={tool.pk}&priority=4"
    assert "No open CVE matches" in admin_client.get(query).content.decode()
    Job.objects.filter(server__name="web-1").update(unknown=[{"component": "x", "reason": ""}])
    assert "No open CVE matches" in admin_client.get(query).content.decode()  # another one
    assert "No open CVE matches" not in admin_client.get("/cves/?priority=4").content.decode()
    Job.objects.filter(server__name="web-1").update(unknown=[{"component": "tool", "reason": ""}])
    page = admin_client.get(query).content.decode()
    assert "No open CVE matches" not in page and "could not determine this component: 1" in page


def test_a_database_without_the_unfixed_cves_is_told(packages, admin_client, monkeypatch):
    """Red Hat family: a CVE without a fix is not published, and cannot be displayed."""
    own = fleet_module.vulns.summaries

    def summaries(release, rows):
        found = own(release, rows)
        if release != "ubuntu:24.04":
            return found
        return [Summary(True, only_fixed=True, dated_at=NOW) for _ in rows]

    monkeypatch.setattr(fleet_module.vulns, "summaries", summaries)
    page = admin_client.get("/cves/?priority=4").content.decode()
    assert "CVEs without a fix are not published" in page and "No open CVE matches" not in page
    response = admin_client.get("/cves/CVE-2026-0001/")
    [item] = response.context["unknown"]
    assert item["why"] == ["This database does not publish the CVEs without a fix."]


# The page of a CVE


def test_page_of_a_cve(packages, admin_client):
    response = admin_client.get("/cves/CVE-2026-0001/")
    page = response.content.decode()
    assert "the fix is in 1.0-2" in page and "did not publish a fix yet" in page
    assert "Servers concerned: 2" in page and len(response.context["rows"]) == 4
    assert "P1 urgent" in page and "Not known: no CVSS score" in page
    assert [place["component"].name for place in response.context["places"]] == ["tool", "other"]
    # The same component elsewhere, where nothing is known: never forgotten.
    [item] = response.context["unknown"]
    assert [server.name for server in item["servers"]] == ["web-3"] and item["why"]
    assert "does not contain this CVE" in page  # nothing was imported from the NVD
    for row in response.context["rows"]:
        opened = row["server"].installations.get(pk=row["installation"])
        assert opened.component == row["component"]


def test_link_to_the_public_page(packages, admin_client):
    page = admin_client.get("/cves/CVE-2026-0001/").content.decode()
    links = re.findall(r'<a [^>]*href="https?:[^>]*>', page)
    url = "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"
    assert links == [f'<a href="{url}" rel="noreferrer">'] and nvd_page("CVE-2026-0001") == url


@pytest.mark.parametrize(
    "text", ["CVE-1", "CVE-2026-1", "cve-2026-0001", "CVE-2026-0001x", "CVE-٢٠٢٦-0001", "x"]
)
def test_only_identifiers_have_a_page(admin_client, text):
    assert admin_client.get(f"/cves/{text}/").status_code == 404
    with pytest.raises(NoReverseMatch):
        reverse("cve_detail", args=[text])


def test_a_cve_that_was_not_found_is_not_absent(packages, admin_client):
    Server.objects.create(name="never", address="192.0.2.9")
    Server.objects.create(name="off", address="192.0.2.9", is_suspended=True)
    page = admin_client.get("/cves/CVE-2026-9999/").content.decode()
    assert "not enough to say that no server is concerned" in page
    assert "not checked, or not completely</a>, for any component: 1" in page
    assert "Servers never collected, or not for more than 3 days</a>: 1" in page
    assert "Suspended servers: 1" in page


def test_old_collections_are_told(packages, admin_client):
    text = "Not collected for more than 3 days: it may have changed"
    assert text not in admin_client.get("/cves/CVE-2026-0002/").content.decode()
    Job.objects.update(started_at=NOW - timedelta(days=4))
    assert admin_client.get("/cves/CVE-2026-0002/").content.decode().count(text) == 2


def test_nothing_found_anywhere_still_tells_what_is_not_determined(packages, admin_client):
    Job.objects.filter(server__name="web-1").update(unknown=[{"component": "x", "reason": ""}])
    page = admin_client.get("/cves/CVE-2026-9999/").content.decode()
    assert "could not determine some components, of any kind: 1" in page
    assert (
        "could not determine some components: 1" in admin_client.get("/calendar/").content.decode()
    )


def test_the_calendar_tells_which_servers_are_not_known(packages, admin_client):
    assert "Some versions can be missing" not in admin_client.get("/calendar/").content.decode()
    Server.objects.create(name="never", address="192.0.2.9")
    page = admin_client.get("/calendar/").content.decode()
    assert "Servers never collected, or not for more than 3 days: 1" in page


def test_old_data_is_told_beside_the_action(packages, admin_client):
    old = NOW - timedelta(days=40)
    CheckedPackage.objects.update(dated_at=old)
    response = admin_client.get("/cves/CVE-2026-0002/")
    assert response.context["unknown"] == []  # the version is already in the list above
    page = response.content.decode()
    row = page.split("did not publish a fix yet.")[1].split("</tr>")[0]
    assert f"{old:%Y-%m-%d}" in row or "days old" in row


def test_versions_that_are_checked_are_not_in_the_unknown_ones(packages, admin_client):
    """Neither those that have the CVE, nor those that do not without any doubt."""
    packages[0].findings.all().delete()  # "tool" is compared, and does not have it any more
    response = admin_client.get("/cves/CVE-2026-0001/")
    assert response.context["unknown"] == []
    page = admin_client.get("/cves/CVE-2026-0003/")
    assert page.context["places"] == [] and page.context["unknown"] == []


def test_what_is_marked_comes_last(tool, mark, install, admin_client, client):
    mark(tool, AFFECTED)
    install("1.3.0", server="web-2")
    call_all([compare.request])
    work()
    places = admin_client.get(f"/cves/{AFFECTED}/").context["places"]
    assert [bool(place["item"].mark) for place in places] == [False, True]


@pytest.mark.parametrize("first", [0, 1])
def test_a_cve_is_new_when_it_is_new_on_one_version(packages, admin_client, first):
    """Whatever the order in which the versions are read."""
    packages[first].findings.filter(cve="CVE-2026-0001").update(opened_at=NOW)
    packages[1 - first].findings.filter(cve="CVE-2026-0001").update(
        opened_at=NOW - timedelta(days=9)
    )
    assert shown(admin_client, "?since=24h") == ["1"]


def test_the_priority_comes_first(packages, admin_client):
    """P1 before a more recent CVE, and before one without a score."""
    now = timezone.now()
    values = {"kind": "open", "is_minor": False, "opened_at": now}
    packages[0].findings.create(cve="CVE-2026-0009", **values)
    EpssFile.objects.create(model="x", published_at=now, imported_at=now, entries=1)
    Epss.objects.create(cve="CVE-2026-0009", score=0.0001, percentile=0.01)
    assert shown(admin_client) == ["1", "2", "9"]
    # Exploited, and P1 like the first one: it comes before one that is only likely to be.
    content = {"exploited": "2026-12-20", "scores": []}
    values = {"published_at": now, "modified_at": now}
    Vulnerability.objects.create(cve="CVE-2026-0009", content=content, **values)
    assert shown(admin_client) == ["9", "1", "2"]


def test_rejected_and_exploited_without_any_server(admin_client):
    values = {"published_at": NOW, "modified_at": NOW}
    content = {"exploited": "2026-12-20", "scores": []}
    Vulnerability.objects.create(cve="CVE-2026-0001", content=content, **values)
    Vulnerability.objects.create(cve="CVE-2026-0002", status="Rejected", **values)
    page = admin_client.get("/cves/CVE-2026-0001/").content.decode()
    assert "Attackers use it" in page and "rejected" not in page
    page = admin_client.get("/cves/CVE-2026-0002/").content.decode()
    assert "This CVE was rejected" in page and "or it could not be read" in page


def test_the_fix_of_an_included_product_is_not_the_one_of_the_component(tool, install):
    row = install(name="gate", server="web-2")
    values = {"included": [{"of": "tool", "names": [TOOL], "about": []}], "decided_at": NOW}
    Decision.objects.update_or_create(component=row.component, defaults=values)
    assert matching.fixed_in([tool, row], AFFECTED) == ["1.4", ""]


def test_a_component_deleted_meanwhile(packages, admin_client, monkeypatch):
    component = Component.objects.get(name="other")
    real = Component.objects.in_bulk
    monkeypatch.setattr(
        type(Component.objects),
        "in_bulk",
        lambda self, keys=None: {k: v for k, v in real(keys).items() if k != component.pk},
    )
    for url in ("/", "/cves/", "/cves/CVE-2026-0002/", "/software/", "/calendar/"):
        assert admin_client.get(url).status_code == 200


def test_a_page_that_forgets_to_compare_fails(packages):
    [version, *_] = fleet_module.Fleet().versions
    with pytest.raises(TypeError):
        version.doubtful  # noqa: B018


def test_an_unimportant_cve_has_a_page(packages, admin_client):
    page = admin_client.get("/cves/CVE-2026-0003/").content.decode()
    assert "considers it unimportant" in page and "Servers concerned: 2" in page


def test_a_component_that_was_not_determined(packages, admin_client):
    server = Server.objects.get(name="web-3")
    server.installations.all().delete()
    Job.objects.filter(server=server).update(unknown=[{"component": "tool", "reason": "x"}])
    page = admin_client.get("/cves/CVE-2026-0001/").content.decode()
    assert re.search(r"web-3</a>: the last collection could not determine tool", page)


# The components compared with the NVD


def test_page_of_a_cve_of_the_nvd(tool, mark, client, clock):
    page, _ = mark(tool, AFFECTED)  # by a manager, who stays connected
    page = client.get(f"/cves/{AFFECTED}/").content.decode()
    assert "Marked as not concerned" in page and "Nothing for now" in page
    assert "Servers concerned: 1" in page  # still displayed
    page = client.get(f"/cves/{AUTHOR}/").content.decode()
    assert "the fix is in 1.4" in page and "Nothing for now" not in page
    page = client.get(f"/cves/{REVIEW}/").content.decode()
    assert "Check by hand" in page and "the version with the fix is not determined" in page
    assert Vulnerability.objects.get(cve=REVIEW).description in page
    assert listed(client, "/cves/") == 2


def test_a_server_that_gets_a_marked_version_is_not_verified(tool, mark, install, client):
    mark(tool, AFFECTED)
    text = "not verified on this server"
    assert text not in client.get(f"/cves/{AFFECTED}/").content.decode()
    install(server="web-2")
    page = client.get(f"/cves/{AFFECTED}/").content.decode()
    assert page.count(text) == 1 and "not verified on 1 server<" in page
    assert text in page.split(">web-2</a>")[1] and text not in page.split(">web-1</a>")[1][:300]


def test_the_supplier_can_have_ported_the_fix(tool, install, client, admin_client, monkeypatch):
    monkeypatch.setattr(matching, "is_supplier_uncertain", lambda row: True)
    page = admin_client.get(f"/cves/{AFFECTED}/").content.decode()
    assert "the fix is in 1.4" in page and "may have ported the fix" in page


def test_the_fix_is_only_given_with_certainty(tool, install, admin_client):
    """1 can be 1.3 or 1.9: nobody knows if 1.4 is the fix to install."""
    assert matching.fixed_in([tool, install("1", server="web-2")], AFFECTED) == ["1.4", ""]
    Vulnerability.objects.filter(cve=AFFECTED).update(content=None)
    assert matching.fixed_in([tool], AFFECTED) == [""]
    page = admin_client.get(f"/cves/{AFFECTED}/").content.decode()
    assert "not known if this CVE is exploited" in page and "could not be read" in page


def test_unknown_exploitation_is_not_no(packages, admin_client):
    page = admin_client.get("/cves/?exploited=yes").content.decode()
    assert "not known if 2 other open CVEs are exploited" in page
    page = admin_client.get("/cves/CVE-2026-0001/").content.decode()
    assert "not known if this CVE is exploited" in page


def test_other_pages_open_the_page_of_a_cve(tool, mark, client):
    mark(tool, AFFECTED)
    page = client.get(f"/installations/{tool.pk}/cves/").content.decode()
    for number in (AFFECTED, AUTHOR, REVIEW):
        assert f'<a href="/cves/{number}/">{number}</a>' in page


def test_texts_of_the_nvd_are_not_trusted(tool, client, admin_client):
    Vulnerability.objects.filter(cve=AFFECTED).update(description="<script>alert(1)</script>")
    page = admin_client.get(f"/cves/{AFFECTED}/").content.decode()
    assert "<script>" not in page and "&lt;script&gt;" in page
    # Asked for by the license of the descriptions
    assert '<a href="https://www.cve.org/Legal/TermsOfUse" rel="noreferrer">' in page


# Calendar


def test_calendar(fleet, admin_client):
    page = admin_client.get("/calendar/")
    assert [row["versions"] for row in page.context["page"]] == [["2.0"]]
    assert "1 version with a later one" in page.content.decode()
    page = admin_client.get("/calendar/?months=0")
    assert [row["versions"] for row in page.context["page"]] == [["2.0"], ["3.1"]]  # nearest first
    text = page.content.decode()
    assert "1 already at end of life" in text and "2 whose state is unknown" in text
    assert "?state=ended" in text and "?state=unknown" in text
    today = timezone.now().date()
    Cycle.objects.filter(name="2").update(eol_date=today)
    lines = admin_client.get("/calendar/?months=0").context["page"]
    assert [row["versions"] for row in lines] == [["3.1"]]
    lines = admin_client.get("/calendar/?ended=yes").context["page"]
    assert [row["versions"] for row in lines] == [["1.5"], ["2.0"]]
    Cycle.objects.filter(name="2").update(eol_date=today + timedelta(days=30))
    web = Tag.objects.create(name="Web")
    web.servers.set(Server.objects.filter(name__in=["ended", "supported"]))
    page = admin_client.get(f"/calendar/?months=0&tag={web.pk}&q=tool").content.decode()
    assert "1 end-of-life date in this period" in page and "0 whose state is unknown" in page
    for state, number in (("ended", 1), ("unknown", 0)):
        url = re.search(rf'href="(/software/\?[^"]*state={state}[^"]*)"', page)[1]
        assert listed(admin_client, url.replace("&amp;", "&")) == number


def test_number_of_queries(packages, admin_client, django_assert_max_num_queries):
    for url in ("/cves/", "/cves/CVE-2026-0001/", "/calendar/"):
        with django_assert_max_num_queries(50):
            admin_client.get(url)


def vague(name, versions="9.7.0-9.7.3"):
    """Its author only names other branches, and the NVD says that this version is not affected."""
    return cve(name, **nvd(cpe(versionEndExcluding="1.0")), **author(versions))


def test_the_page_of_a_cve_names_the_product_of_its_author(
    imported, publish, install, decide, admin_client
):
    row = install()
    decide(row, TOOL)
    shell = author("< 1.4", "Tool Shell") | nvd(cpe(versionEndExcluding="1.4"))
    publish(cve("CVE-2026-0001", **shell))
    for url in ("/cves/CVE-2026-0001/", f"/installations/{row.pk}/cves/"):
        assert "names another one: tool shell" in admin_client.get(url).content.decode()


def test_what_nothing_links_to_the_version_comes_last(
    imported, publish, install, decide, client, admin
):
    """In the same priority only."""
    unnamed = {"vulnerable": True, "criteria": "cpe:2.3:a:example:tool:-:*:*:*:*:*:*:*"}
    publish(
        cve("CVE-2026-0001", **author("some versions")),
        vague("CVE-2026-0002"),
        cve("CVE-2026-0003", **nvd(unnamed)),
        cve("CVE-2026-0004", **author("some versions")),
    )
    row = install()
    decide(row, TOOL)
    client.force_login(admin)
    assert shown(client) == ["4", "1", "3", "2"]
    page = client.get(f"/installations/{row.pk}/cves/")
    assert [item.cve[-1] for item in page.context["sections"]["review"]] == ["4", "1", "3", "2"]
    text = " ".join(page.content.decode().split())
    assert "The affected versions could not be compared. <strong>2</strong>" in text
    assert "The NVD names the product, without any version. <strong>1</strong>" in text
    assert "only names other branches, and says nothing about this one. <strong>1</strong>" in text
    # A higher priority wins.
    Epss.objects.create(cve="CVE-2026-0002", score=0.9, percentile=0.99)
    assert shown(client)[0] == "2"


def test_the_version_2_of_cvss_is_told(packages, admin_client):
    now = timezone.now()
    values = {"published_at": now, "modified_at": now}
    for number, version in ((1, "2.0"), (2, "3.1")):
        score = {"source": "nvd@nist.gov", "type": "Primary", "version": version, "score": 5.0}
        content = {"exploited": "", "scores": [score], "configurations": []}
        Vulnerability.objects.create(cve=f"CVE-2026-000{number}", content=content, **values)
    page = admin_client.get("/cves/?q=0001").content.decode()
    assert "CVSS 2, the only version published" in page
    assert "CVSS 2, the" in admin_client.get("/cves/CVE-2026-0001/").content.decode()
    assert "CVSS 2, the" not in admin_client.get("/cves/?q=0002").content.decode()
    assert "CVSS 2, the" not in admin_client.get("/cves/CVE-2026-0002/").content.decode()
