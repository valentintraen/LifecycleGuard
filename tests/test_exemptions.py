"""CVEs marked as not concerned: decision, end, and what is displayed."""

# Fixtures imported from the other tests:
# ruff: noqa: F401, F811

import re
from datetime import timedelta

import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from accounts.roles import Role
from audit.models import AuditEntry
from exemptions import services
from exemptions.models import Exemption
from inventory.models import Server, Tag
from jobs.models import Job
from jobs.services import call_all, enqueue
from matching import compare
from matching.models import CheckedVersion, Result
from matching.verdict import NO_VERSION, OTHER_BRANCHES, OTHER_PRODUCT
from nvd.models import State, Vulnerability
from vulns import services as vulns
from vulns.models import Advisories, Finding, Source

from .nvd_files import cve
from .test_matching import (
    TOOL,
    author,
    cpe,
    data,
    decide,
    install,
    nvd,
    publish,
    show,
)
from .test_nvd_import import clock, imported, site, work

pytestmark = pytest.mark.django_db
AFFECTED, AUTHOR, REVIEW = "CVE-2026-0010", "CVE-2026-0011", "CVE-2026-0012"
REASON = "The module that has the fault is disabled."


@pytest.fixture
def tool(data, install, decide):
    row = install()
    decide(row, TOOL)
    return row


@pytest.fixture
def mark(client, make_user):
    """Use the pages, like a person."""
    manager = make_user("bob", Role.MANAGER)

    def do(row, *cves, reason=REASON, seen=None):
        client.force_login(manager)
        url = f"/installations/{row.pk}/not-concerned/"
        page = client.get(url, {"cve": cves}).content.decode()
        found = re.search(r'name="seen" value="(\w+)"', page)
        values = {"cve": cves, "reason": reason, "seen": seen or (found[1] if found else "")}
        response = client.post(url, values)
        return page, response

    return do


def review():
    call_all([services.review])


def active():
    return sorted(Exemption.objects.filter(closed_at=None).values_list("cve", flat=True))


def count(page):
    """Numbers of the summary: (affected, according to the author, to review, marked)."""
    texts = [r"(\d+) affects? this", r"(\d+) according to", r"(\d+) to review", r"(\d+) marked as"]
    return tuple(int(m[1]) if (m := re.search(text, page)) else 0 for text in texts)


def test_a_marked_cve_is_displayed_apart(tool, mark, show, clock):
    assert count(show(tool)[0]) == (1, 1, 1, 0)
    page, response = mark(tool, AFFECTED)
    assert AFFECTED in page and "web-1" in page and "1.2.0" in page
    assert response.status_code == 302
    page, detail = show(tool)
    assert count(page) == (0, 1, 1, 1)
    section = detail.split("Not concerned: 1")[1]
    assert all(text in section for text in (AFFECTED, REASON, "bob", f"{clock.now:%Y-%m-%d}"))
    assert "Affected: 1" not in detail and "Undo" in section
    entry = AuditEntry.objects.get(action="CVEs marked as not concerned")
    assert (entry.author_name, entry.object_name) == ("bob", "tool")
    assert entry.details["CVEs"] == AFFECTED and entry.details["reason"] == REASON
    assert entry.details["version"] == "1.2.0" and entry.details["source"] == "NVD"


def test_marks_never_give_none_found(tool, mark, show):
    mark(tool, AFFECTED, AUTHOR, REVIEW)
    page, detail = show(tool)
    assert count(page) == (0, 0, 0, 3)
    assert "None found" not in page + detail and f"/installations/{tool.pk}/cves/" in page


@pytest.mark.parametrize("reason", ["", "   ", "too short", " short    ", "x" * 501])
def test_a_reason_is_mandatory(tool, mark, reason):
    _, response = mark(tool, AFFECTED, reason=reason)
    assert response.status_code == 200 and "errorlist" in response.content.decode()
    assert active() == []


def test_the_reason_is_untrusted_text(tool, mark, show):
    mark(tool, AFFECTED, reason="<script>alert(1)</script> disabled")
    assert "<script>alert" not in show(tool)[1] and "&lt;script&gt;alert" in show(tool)[1]


def test_a_viewer_reads_the_reason_without_any_action(tool, mark, client, make_user):
    mark(tool, AFFECTED)
    client.force_login(make_user("eve", Role.VIEWER))
    page = client.get(f"/installations/{tool.pk}/cves/").content.decode()
    assert REASON in page
    assert (
        "Undo" not in page and 'type="checkbox" name' not in page and "/not-concerned/" not in page
    )
    url = f"/not-concerned/{Exemption.objects.get().pk}/undo/"
    assert client.post(url).status_code == 403
    assert client.post(f"/installations/{tool.pk}/not-concerned/").status_code == 403
    assert active() == [AFFECTED]


# Several at once


def test_several_cves_are_listed_and_there_is_no_select_all(tool, mark, show):
    detail = show(tool)[1]
    assert detail.count('type="checkbox" name') == 3 and "elect all" not in detail
    page, _ = mark(tool, AFFECTED, REVIEW)
    assert AFFECTED in page and REVIEW in page and AUTHOR not in page
    assert active() == [AFFECTED, REVIEW]
    entry = AuditEntry.objects.get(action="CVEs marked as not concerned")
    assert entry.details["CVEs"] == f"{AFFECTED}, {REVIEW}"


def exploit(*cves):
    for row in Vulnerability.objects.filter(cve__in=cves):
        row.content["exploited"] = "2026-12-20"
        row.save()


def test_an_exploited_cve_is_marked_alone(tool, mark, show):
    exploit(AFFECTED)
    detail = show(tool)[1]
    assert detail.count('type="checkbox" name') == 2
    assert f"Open and known to be exploited: {AFFECTED}." in detail  # its list can be folded
    page, response = mark(tool, AFFECTED, REVIEW)
    assert "alone" in page + response.content.decode() and active() == []
    page, response = mark(tool, AFFECTED)
    assert "Known to be exploited" in page and response.status_code == 302
    assert active() == [AFFECTED]
    review()
    assert active() == [AFFECTED]  # it was known at the decision
    detail = show(tool)[1]
    assert "Known to be exploited" in detail.split("Not concerned: 1")[1]
    assert "Open and known" not in detail and "1 known to be exploited" in detail


def test_what_is_not_known_about_the_exploitation_is_said(tool, mark):
    Vulnerability.objects.filter(cve=AFFECTED).update(content=None)
    assert "It is not known if it is exploited" in mark(tool, AFFECTED)[0]


@pytest.mark.parametrize("cves", [(), ("CVE-2026-0014",), ("CVE-1' OR 1=1",), (AFFECTED,) * 2])
def test_only_the_open_cves_can_be_marked(tool, mark, cves):
    mark(tool, *cves)
    assert active() == sorted(set(cves) & {AFFECTED})


def test_the_same_form_sent_twice(tool, mark):
    mark(tool, AFFECTED)
    _, response = mark(tool, AFFECTED, seen="x")
    assert response.status_code != 500 and Exemption.objects.count() == 1


def test_what_changed_after_the_confirmation_page_is_read_again(tool, mark, client, install):
    url = f"/installations/{tool.pk}/not-concerned/"
    mark(tool, reason="nothing")
    page = client.get(url, {"cve": AFFECTED}).content.decode()
    seen = re.search(r'name="seen" value="(\w+)"', page)[1]
    install(server="web-2")
    response = client.post(url, {"cve": AFFECTED, "reason": REASON, "seen": seen})
    page = response.content.decode()
    assert active() == [] and "changed" in page and "web-2" in page and REASON in page
    seen = re.search(r'name="seen" value="(\w+)"', page)[1]
    client.post(url, {"cve": AFFECTED, "reason": REASON, "seen": seen})
    assert active() == [AFFECTED]


# Undo


def test_undo(tool, mark, client, show):
    mark(tool, AFFECTED)
    url = f"/not-concerned/{Exemption.objects.get().pk}/undo/"
    page = client.get(url).content.decode()
    assert AFFECTED in page and REASON in page and active() == [AFFECTED]
    assert client.post(url).status_code == 302
    assert client.post(url).status_code == 302  # twice: nothing more
    page, detail = show(tool)
    assert count(page) == (1, 1, 1, 0)
    assert "Former decisions" in detail and REASON in detail and "Undone by bob" in detail
    entry = AuditEntry.objects.get(action="mark as not concerned undone")
    assert (entry.author_name, entry.details["CVEs"]) == ("bob", AFFECTED)


def test_the_author_stays_readable_without_the_account(tool, mark, show, make_user):
    mark(tool, AFFECTED)
    Exemption.objects.get().author.delete()
    assert "bob" in show(tool)[1].split("Not concerned: 1")[1]


# Another version, another server


def test_another_version_is_open_with_a_reminder(tool, mark, show, install, clock):
    install(server="web-2")
    mark(tool, AFFECTED)
    tool.ended_at = clock.now
    tool.save()
    new = install("1.3.0")
    call_all([compare.request])
    work()
    review()
    page, detail = show(new)
    assert count(page) == (1, 1, 1, 0)
    assert "Marked as not concerned for 1.2.0" in detail and REASON in detail
    assert active() == [AFFECTED]  # still on web-2
    other = Server.objects.get(name="web-2").installations.get()
    assert count(show(other)[0]) == (0, 1, 1, 1)


def test_a_mark_ends_with_the_last_server(tool, mark, install, show, clock):
    mark(tool, AFFECTED)
    tool.ended_at = clock.now
    tool.save()
    review()
    review()
    assert active() == [] and Exemption.objects.get().closing == "ended"
    entry = AuditEntry.objects.get(action="mark as not concerned ended")
    assert entry.author_name == "" and entry.details["CVEs"] == AFFECTED
    back = install()
    assert count(show(back)[0]) == (1, 1, 1, 0)  # a new decision is needed


def test_a_failed_collection_changes_nothing(tool, mark, show, clock):
    mark(tool, AFFECTED)
    clock.now += timedelta(days=5)
    enqueue(None, Job.Type.COLLECT, [tool.server])
    work()
    assert Job.objects.filter(type=Job.Type.COLLECT).get().status == "failed"
    review()
    assert active() == [AFFECTED] and count(show(tool)[0]) == (0, 1, 1, 1)


def test_a_new_server_inherits_the_mark_and_is_not_verified(tool, mark, install, show):
    install(server="web-2")
    mark(tool, AFFECTED)
    assert "Not verified" not in show(tool)[1]
    new = install(server="web-3")
    page, detail = show(new)
    assert count(page) == (0, 1, 1, 1) and "not verified on this server" in page
    text = detail.split("Not verified on")[1].split("</td>")[0]
    assert "web-3" in text and "web-2" not in text and "web-1" not in text
    page, detail = show(tool)
    assert "not verified on this server" not in page and "web-3" in detail


def test_a_server_that_comes_back_to_the_version_is_not_verified(
    tool,
    mark,
    install,
    show,
    clock,
):
    other = install(server="web-2")
    mark(tool, AFFECTED)
    other.ended_at = clock.now
    other.save()
    assert "not verified on this server" in show(install(server="web-2"))[0]


# What questions a mark


def changed(name, minute, **fields):
    return cve(name, modified=f"2026-12-27T11:{minute}:00.000", **fields)


def test_a_result_that_changes_questions_the_mark(tool, mark, publish, show):
    mark(tool, REVIEW, AUTHOR)
    publish(changed(REVIEW, 30, **nvd(cpe(versionEndExcluding="1.4"))))
    # Before the worker writes it, and after.
    for _ in range(2):
        page, detail = show(tool)
        assert count(page) == (2, 0, 0, 1)
        assert "Marked as not concerned" in detail and "result changed" in detail
        review()
    assert active() == [AUTHOR]
    closed = Exemption.objects.exclude(closed_at=None).get()
    assert closed.closing == "questioned"
    entry = AuditEntry.objects.get(action="mark as not concerned questioned")
    assert entry.author_name == "" and "result changed" in entry.details["why"]
    # It does not come back by itself with the former result.
    publish(changed(REVIEW, 40, **author("some versions")))
    review()
    assert count(show(tool)[0]) == (1, 0, 1, 1)
    # A new decision is possible.
    mark(tool, REVIEW)
    assert count(show(tool)[0]) == (1, 0, 0, 2)


def test_a_new_decision_before_the_worker_wrote_the_question(tool, mark, publish):
    mark(tool, REVIEW)
    publish(changed(REVIEW, 30, **nvd(cpe(versionEndExcluding="1.4"))))
    Exemption.objects.update(closed_at=None, closing="", closing_reason="")
    mark(tool, REVIEW)
    assert active() == [REVIEW] and Exemption.objects.count() == 2


def test_a_cve_that_becomes_exploited_questions_the_mark(tool, mark, show):
    mark(tool, AFFECTED, REVIEW)
    exploit(AFFECTED)
    for _ in range(2):
        page, detail = show(tool)
        assert count(page) == (1, 1, 0, 1)
        assert "Known to be exploited" in detail and "exploited since the decision" in detail
        review()
    assert active() == [REVIEW]


def test_other_versions_or_scores_with_the_same_result_keep_the_mark(tool, mark, publish, show):
    """A limit that is written in the requirements: see CVE-13."""

    def scored(score, minute, end):
        data = {"version": "3.1", "baseScore": score, "vectorString": "CVSS:3.1/AV:N"}
        metric = {"source": "security@example.com", "type": "Primary", "cvssData": data}
        ranges = nvd(cpe(versionEndExcluding=end))
        publish(changed(AFFECTED, minute, metrics={"cvssMetricV31": [metric]}, **ranges))
        content = Vulnerability.objects.get(cve=AFFECTED).content
        assert content["scores"][0]["score"] == score and end in str(content["configurations"])

    scored(5.0, 30, "1.4")
    page, _ = mark(tool, AFFECTED)
    assert "or that becomes P2 or P3, stays marked" in page  # the author is told
    scored(9.8, 40, "1.9")
    review()
    assert active() == [AFFECTED] and count(show(tool)[0]) == (0, 1, 1, 1)


def test_new_rules_with_the_same_result_keep_the_mark(tool, mark, show):
    mark(tool, AFFECTED, REVIEW)
    CheckedVersion.objects.update(rules=0)
    review()
    call_all([compare.request])
    work()
    review()
    assert active() == [AFFECTED, REVIEW] and count(show(tool)[0]) == (0, 1, 0, 2)
    # Even when the results are written again.
    Result.objects.all().delete()
    review()
    CheckedVersion.objects.update(rules=0)
    call_all([compare.request])
    work()
    review()
    assert active() == [AFFECTED, REVIEW] and count(show(tool)[0]) == (0, 1, 0, 2)


@pytest.mark.parametrize(
    ("kind", "before", "now"),
    [
        ("review", "The affected versions could not be compared.", NO_VERSION),
        ("review", "The affected versions could not be compared.", OTHER_BRANCHES),
        ("affected", "", OTHER_PRODUCT.format(name="tool shell")),
    ],
)
def test_a_reason_that_only_explains_better_keeps_the_mark(tool, mark, kind, before, now):
    results = Result.objects.filter(cve=REVIEW)
    for first, second in ((before, now), (now, before)):
        results.update(kind=kind, reason=first)
        mark(tool, REVIEW)
        results.update(reason=second)
        review()
        assert active() == [REVIEW]
        Exemption.objects.all().delete()


def test_new_rules_with_another_result_question_the_mark(tool, mark):
    mark(tool, REVIEW)
    Result.objects.filter(cve=REVIEW).update(kind="affected", reason="")
    review()
    assert active() == []


# Packages of a distribution


@pytest.fixture
def package(install):
    """`openssl` has two CVEs without a fix, on Debian."""
    now = timezone.now()
    dates = {"imported_at": now, "published_at": now}
    sizes = {"debian:trixie": 2, "debian:forky": 2}
    Source.objects.create(key="debian", sizes=sizes, **dates)
    entries = [["CVE-2026-0101", "open", "", False], ["CVE-2026-0102", "open", "", True]]
    for release in sizes:
        Advisories.objects.create(release=release, package="openssl", entries=entries)

    def do(server="web-1", release="debian:trixie"):
        fields = {"source_package": "openssl", "source_version": "3.5.1-1"}
        row = install(
            "3.5.1-1",
            name="openssl",
            server=server,
            release=release,
            origin="package",
            provider="distribution",
            **fields,
        )
        vulns.check(release, [row])
        return row

    return do


def test_marks_of_the_packages_of_a_distribution(package, mark, show):
    row = package()
    page, response = mark(row, "CVE-2026-0101", "CVE-2026-0102")
    assert response.status_code == 302 and "debian trixie" in page
    page, detail = show(row)
    assert "2 marked as not concerned" in page
    assert "No known CVE" not in page + detail and "without a fix" not in page
    assert "Not concerned: 2" in detail


def test_a_mark_is_not_valid_for_another_release(package, mark, show):
    mark(package(), "CVE-2026-0101")
    page, detail = show(package("web-2", "debian:forky"))
    assert "marked as" not in page and "1 without a fix" in page
    assert "Marked as not concerned for 3.5.1-1 (debian trixie)" in detail


def test_a_fix_that_is_published_questions_the_mark(package, mark, show):
    row = package()
    mark(row, "CVE-2026-0101")
    vulns.compare_all(Source.objects.get())
    review()
    assert active() == ["CVE-2026-0101"]  # the same import again
    fixed = [["CVE-2026-0101", "fixed", "3.5.1-2", False]]
    Advisories.objects.update(entries=fixed)
    vulns.compare_all(Source.objects.get())
    page, _ = show(row)
    assert "1 fixed by an update" in page and "marked as" not in page
    review()
    assert active() == [] and Finding.objects.filter(closed_at=None).count() == 1


def test_another_fixed_version_questions_the_mark(package, mark):
    def publish_fix(version):
        Advisories.objects.update(entries=[["CVE-2026-0101", "fixed", version, False]])
        vulns.compare_all(Source.objects.get())
        review()

    row = package()
    publish_fix("3.5.1-2")
    mark(row, "CVE-2026-0101")
    publish_fix("3.5.1-2")
    assert active() == ["CVE-2026-0101"]
    publish_fix("3.5.1-3")
    assert active() == []


def test_a_distribution_that_is_not_determined_ends_nothing(package, mark, show):
    row = package()
    mark(row, "CVE-2026-0101")
    row.provider = ""
    row.save()
    review()
    assert active() == ["CVE-2026-0101"]
    row.provider = "other"
    row.save()
    review()
    assert active() == []


def test_a_mark_whose_cve_is_not_found_now_stays_visible(tool, mark, show):
    mark(tool, REVIEW)
    Result.objects.filter(cve=REVIEW).update(closed_at=timezone.now())
    review()
    page, detail = show(tool)
    assert active() == [REVIEW] and count(page) == (1, 1, 0, 0)
    assert "Marked, but not found now: 1" in detail and "Undo" in detail


def test_a_result_that_is_not_checked_stays_not_checked(tool, mark, show):
    mark(tool, AFFECTED, AUTHOR, REVIEW)
    State.objects.update(covered_until=None)
    page, detail = show(tool)
    assert "Not checked" in page and "None found" not in page + detail


def test_the_number_of_queries_does_not_depend_on_the_marks(tool, mark, install, show):
    mark(tool, AFFECTED)
    show(tool)
    with CaptureQueriesContext(connection) as one:
        show(tool)
        review()
    for version in ("1.2.1", "1.2.2", "1.2.3"):
        row = install(version)
        call_all([compare.request])
        work()
        mark(row, AFFECTED, REVIEW)
    show(tool)
    with CaptureQueriesContext(connection) as many:
        show(tool)
        review()
    assert len(many) <= len(one)


def test_the_audit_log_keeps_each_mark_of_a_deleted_component(tool, mark, client, make_user):
    """CVE-13: nothing is lost. Neither the version, nor the reason, nor how it ended."""
    mark(tool, AFFECTED)
    former = Exemption.objects.get()
    Exemption.objects.create(
        component=tool.component,
        source="nvd",
        origin="docker",
        version="1.0",
        cve="CVE-2026-0099",
        reason="Another decision.",
        state=[],
        author_name="carol",
        created_at=timezone.now(),
        closed_at=timezone.now(),
        closing="undone",
        closing_reason="Undone by carol.",
    )
    client.force_login(make_user("root", Role.ADMIN))
    client.post(f"/components/{tool.component_id}/delete/")
    assert not Exemption.objects.exists()
    entries = AuditEntry.objects.filter(action__startswith="marks as not concerned deleted")
    found = {entry.details["CVEs"]: entry.details for entry in entries if "reason" in entry.details}
    assert found.keys() == {AFFECTED, "CVE-2026-0099"}
    assert (found[AFFECTED]["version"], found[AFFECTED]["reason"]) == (former.version, REASON)
    assert found[AFFECTED]["marked on"] == f"{former.created_at:%Y-%m-%d}"
    assert found[AFFECTED]["state"] == "Active"
    assert found["CVE-2026-0099"]["state"].startswith("Undone, ")
    assert "carol" not in str(found)  # the name of an account is only where it can be replaced


def test_the_tags_of_each_mark_are_kept(tool, mark, client, make_user):
    """Marks with the same reason, on the same day, for different servers."""
    mark(tool, AFFECTED)
    former = Exemption.objects.get()
    tags = [Tag.objects.create(name=name) for name in ("north", "south")]
    for number, own in enumerate([[tags[0].pk], [tags[1].pk], None], start=91):
        former.pk, former.cve, former.tags = None, f"CVE-2026-00{number}", own
        former.save()
    client.force_login(make_user("root", Role.ADMIN))
    client.post(f"/components/{tool.component_id}/delete/")
    entries = AuditEntry.objects.filter(action__startswith="marks as not concerned deleted")
    each = [row.details for row in entries if "reason" in row.details]
    found = {details["CVEs"]: details.get("tags") for details in each}
    assert found.pop("CVE-2026-0091") == "north" and found.pop("CVE-2026-0092") == "south"
    assert [*found.values()] == [None]
