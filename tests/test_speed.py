"""Many CVEs on many servers: what is read once, and the same numbers as when nothing is saved."""

# ruff: noqa: F811

import random
import re
from collections import Counter
from datetime import UTC, datetime

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from accounts.roles import Role
from dashboards.fleet import Entry, levels_of, merged
from dashboards.services import CveRow
from exemptions.services import LABELS, Found
from matching import services as matching
from matching.models import Choice, Result
from nvd.models import Vulnerability
from nvd.services import published
from scores.models import Epss, EpssFile
from scores.rules import Priority

from .nvd_files import cve
from .test_exemptions import mark, tool  # noqa: F401
from .test_matching import (  # noqa: F401
    TOOL,
    author,
    cpe,
    data,
    decide,
    install,
    nvd,
    publish,
)
from .test_nvd_import import clock, imported, site  # noqa: F401

pytestmark = pytest.mark.django_db
NUMBER = 230


def names_in(page, section):
    """The CVEs of the table under a title."""
    after = page.partition(f'id="{section}"')[2].partition("<h2")[0]
    return re.findall(r'<th role="rowheader".*?>(CVE-[\d-]+)</a>', after, flags=re.S)


@pytest.fixture
def kernel(data, install, decide, publish):
    """A version with many CVEs, as a kernel has."""
    row = install()
    decide(row, TOOL)
    many = [
        cve(f"CVE-2026-{number}", **nvd(cpe(versionEndExcluding="1.4")))
        for number in range(1000, 1000 + NUMBER)
    ]
    many[0]["cisaExploitAdd"] = "2026-12-01"
    publish(*many)
    return row


@pytest.mark.parametrize("url", ["/", "/cves/", "/software/"])
def test_what_the_nvd_published_is_read_once_and_never_opened(kernel, admin_client, url):
    with CaptureQueriesContext(connection) as queries:
        assert admin_client.get(url).status_code == 200
    reads = [
        query["sql"]
        for query in queries
        if 'FROM "nvd_vulnerability"' in query["sql"] and "CVE-2026-1000" in query["sql"]
    ]
    assert len(reads) == 1
    # Is it null, and nothing more: opening it for 20,000 CVEs takes most of the time.
    assert '"content" ->' not in reads[0] and '"content",' not in reads[0]


def test_each_cve_is_on_one_page_of_its_list(kernel, admin_client, monkeypatch):
    described, real = [], matching.details
    monkeypatch.setattr(matching, "details", lambda *a: described.append(a) or real(*a))
    url, seen = f"/installations/{kernel.pk}/cves/", []
    for number, expected in ((1, 100), (2, 100), (3, NUMBER + 1 - 200)):
        described.clear()
        page = admin_client.get(url, {"affected": number}).content.decode()
        names = names_in(page, "affected")
        assert len(names) == expected and len(described) == expected + 2  # and the other lists
        assert f"Affected: {NUMBER + 1}" in page  # the total, on each page
        assert f"Page {number} of 3" in page
        assert "Open and known to be exploited: CVE-2026-1000" in page
        assert names_in(page, "author") == ["CVE-2026-0011"]
        seen += names
    assert len(set(seen)) == len(seen) == NUMBER + 1
    # The most recent first, except the exploited one.
    assert seen[:2] == ["CVE-2026-1000", "CVE-2026-1229"] and seen[-1] == "CVE-2026-0010"


def test_an_exploited_cve_is_before_the_others_of_its_priority(kernel, admin_client):
    """More than 100 urgent CVEs would leave it for the second page."""
    now = timezone.now()
    EpssFile.objects.create(model="x", published_at=now, imported_at=now, entries=1)
    for number in range(1100, 1000 + NUMBER):
        Epss.objects.create(cve=f"CVE-2026-{number}", score=0.9, percentile=0.99)
    page = admin_client.get(f"/installations/{kernel.pk}/cves/").content.decode()
    names = names_in(page, "affected")
    assert names[:2] == ["CVE-2026-1000", "CVE-2026-1229"] and "P1 urgent: 131" in page


def test_the_pages_of_a_list_keep_those_of_the_others(kernel, admin_client):
    url = f"/installations/{kernel.pk}/cves/"
    page = admin_client.get(url, {"affected": 2, "review": 1}).content.decode()
    assert 'href="?affected=3&amp;review=1#affected"' in page
    assert 'href="?affected=1&amp;review=1#affected"' in page
    # A folded list is open when a person asked for one of its pages.
    assert "<details open>" in page
    assert "<details open>" not in admin_client.get(url).content.decode()


def test_a_marked_cve_leaves_the_pages(kernel, mark, admin_client):
    mark(kernel, "CVE-2026-1100")
    page = admin_client.get(f"/installations/{kernel.pk}/cves/").content.decode()
    assert f"Affected: {NUMBER}" in page and "Not concerned: 1" in page
    summary = page.partition("<h2")[0]
    assert "P1 urgent: 1<" in summary and f"Not scored: {NUMBER + 1}" in summary
    urls = (f"/installations/{kernel.pk}/cves/?affected={number}" for number in (1, 2, 3))
    pages = [names_in(admin_client.get(url).content.decode(), "affected") for url in urls]
    assert "CVE-2026-1100" not in sum(pages, [])


def test_the_numbers_of_several_versions_count_a_cve_once():
    """The same as after merging them all, which is too slow for 1,000 servers with a kernel."""
    chance = random.Random(1)
    priorities = {
        f"CVE-2026-{n:04}": Priority(chance.choice([1, 2, 3, 4, None])) for n in range(60)
    }
    for _ in range(200):
        entries = []
        for _ in range(chance.randint(1, 5)):
            names = chance.sample(sorted(priorities), chance.randint(0, 40))
            found = {name: Found("affected", [], False, priorities[name], None) for name in names}
            entries.append(Entry("", None, [], found=found))
        expected = Counter(item.priority.level for item in merged(entries, "found").values())
        assert levels_of(entries) == expected
        assert levels_of(entries) == expected  # counting changes nothing


def test_the_copies_of_the_scores_follow_the_content(db):
    values = {"modified_at": "2026-12-01T00:00Z", "published_at": "2026-12-01T00:00Z"}
    scores = [{"source": "nvd@nist.gov", "type": "Primary", "version": "3.1", "score": 9.8}]
    contents = {
        "CVE-2026-0001": {"scores": scores, "exploited": "2026-12-01"},
        "CVE-2026-0002": {"scores": [], "exploited": ""},
        "CVE-2026-0003": None,  # it could not be read
        "CVE-2026-0004": None,
    }
    for name, content in contents.items():
        is_apart = name == "CVE-2026-0004"
        Vulnerability.objects.create(
            cve=name, content=content, is_exploited_apart=is_apart, **values
        )
    known, own = published([*contents, "CVE-2026-0005"])
    # Missing: not known. Never "not exploited", nor "no score".
    assert known == {"CVE-2026-0001": True, "CVE-2026-0002": False, "CVE-2026-0004": True}
    assert own == {
        "CVE-2026-0001": scores,
        "CVE-2026-0002": [],
        "CVE-2026-0003": None,
        "CVE-2026-0004": None,
    }
    Vulnerability.objects.filter(cve="CVE-2026-0001").update(content=contents["CVE-2026-0002"])
    known, own = published(["CVE-2026-0001"])
    assert known == {"CVE-2026-0001": False} and own == {"CVE-2026-0001": []}


def test_the_results_of_a_cve_are_always_in_the_same_order():
    """A set gave another order at each start of the application."""
    row = CveRow("CVE-2026-0010", None, labels=set(reversed(LABELS.values())))
    assert row.results == list(LABELS.values())


def test_the_date_of_a_result_is_the_one_that_was_saved(kernel, admin_client):
    """ "New" and "First seen" come from it."""
    first = datetime(2025, 3, 4, 5, 6, 7, 89000, tzinfo=UTC)
    Result.objects.filter(cve="CVE-2026-1001").update(opened_at=first)
    [rows] = matching.open_results([kernel], {"CVE-2026-1001"})
    assert [row.opened_at for row in rows] == [first]


def test_a_version_that_is_not_compared_has_no_number(kernel, admin_client):
    """Old results are kept: their numbers would look like those of today."""
    url = f"/installations/{kernel.pk}/cves/"
    assert "Not scored:" in admin_client.get(url).content.decode().partition("<h2")[0]
    Choice.objects.all().delete()
    page = admin_client.get(url).content.decode()
    assert "Not checked" in page and "Not scored:" not in page


def test_a_manager_knows_that_a_selection_is_for_one_page(kernel, client, make_user):
    text = "The selection only concerns this page"
    for role, is_shown in ((Role.MANAGER, True), (Role.VIEWER, False)):
        client.force_login(make_user(role.value, role))
        page = client.get(f"/installations/{kernel.pk}/cves/").content.decode()
        assert (text in page) is is_shown
