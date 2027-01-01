"""Scores and priority of the CVEs (CVE-3, CVE-4)."""

# Fixtures imported from the other tests:
# ruff: noqa: F401, F811

import gzip
import re
from datetime import UTC, datetime, timedelta

import pytest
from django.utils import timezone, translation

from accounts.roles import Role
from catalog.models import Component
from config.language import tr
from config_store.internet import InternetError, NotFound, Refused, Response
from exemptions.models import Exemption
from inventory.models import Server
from jobs.models import Job
from jobs.services import enqueue_alone, run_next
from matching.models import Result
from nvd.models import State, Vulnerability
from scores import feed, importer
from scores.models import Epss, EpssFile
from scores.rules import EXPLANATION, NVD, by_source, level_of, percent, priority
from vulns.models import CheckedPackage
from vulns.rules import RULES

from .test_api import make_token
from .test_exemptions import AFFECTED, AUTHOR, REVIEW, active, mark, review, tool
from .test_matching import data, decide, install, nvd, publish, show
from .test_nvd_import import clock, imported, site, work

NOW = datetime(2026, 12, 28, 10, tzinfo=UTC)


# Priority


@pytest.mark.parametrize(
    ("epss", "percentile", "cvss", "level"),
    [
        (0.10, 0.5, None, 1),
        (0.10, 0.99, 10, 1),
        (0.09999, 0.95, None, 2),
        (0.09999, 0.94999, 10, 3),  # CVSS does not count with EPSS
        (0.0, 0.80, None, 3),
        (0.0, 0.79999, 10, 4),
        (0.0, 0.0, None, 4),
        (None, None, 10, 2),
        (None, None, 9.0, 2),
        (None, None, 8.9, 3),
        (None, None, 7.0, 3),
        (None, None, 6.9, 4),
        (None, None, 0.0, 4),  # scored
        (None, None, None, None),  # never low
    ],
)
def test_every_row_and_threshold(epss, percentile, cvss, level):
    assert level_of(epss, percentile, cvss) == level


def cvss(score, version="3.1", source=NVD):
    return {"score": score, "version": version, "source": source, "type": "Primary"}


def test_the_highest_score_counts():
    assert priority(None, [cvss(5.0), cvss(9.8), cvss(10.0, "2.0")]).level == 2
    assert priority(None, [cvss(9.8), cvss(6.0, "4.0")]).level == 2  # never hidden by the last one
    assert priority(None, [cvss(9.8, "2.0")]).level == 2  # nothing else
    assert priority(None, []).label == "Not scored"


def test_the_score_of_the_nvd_comes_before_that_of_the_author():
    author = cvss(6.0, "4.0", "example.com")
    assert priority(None, [author, cvss(9.8)]).level == 2
    assert priority(None, [author]).level == 4  # the NVD gives none
    assert by_source([author, cvss(9.8), cvss(10, "2.0")]) == ([cvss(9.8)], [author])


@pytest.mark.parametrize(
    ("epss", "scores", "level"),
    [
        ((0.0, 0.1), [], None),  # not low
        ((0.0, 0.1), [cvss(5.0)], 4),
        ((0.0, 0.1), [cvss(9.8)], 2),
        ((0.0, 0.8), [cvss(5.0)], 3),
        ((0.0, 0.8), [], 3),
        ((0.2, 0.9), [cvss(5.0)], 1),
        (None, [], None),
    ],
)
def test_old_scores_of_epss_only_raise_the_priority(epss, scores, level):
    assert priority(epss, scores, is_expired=True).level == level


OTHER = "security@example.com"


@pytest.mark.parametrize(
    ("scores", "score", "version"),
    [
        # Two real cases: the NVD only gave the version 2, and an author gave the version 3.
        ([cvss(4.6, "2.0"), cvss(7.8, "3.1", OTHER)], 7.8, "3.1"),
        ([cvss(2.1, "2.0"), cvss(4.0, "3.1", OTHER)], 4.0, "3.1"),
        ([cvss(10.0, "2.0"), cvss(5.0, "4.0", OTHER)], 5.0, "4.0"),  # even when it is lower
        ([cvss(5.0), cvss(9.8, "3.1", OTHER)], 5.0, "3.1"),  # the NVD first, as before
        ([cvss(4.6, "2.0"), cvss(9.0, "2.0", OTHER)], 4.6, "2.0"),
        ([cvss(9.0, "2.0", OTHER)], 9.0, "2.0"),
        ([], None, ""),
    ],
)
def test_the_version_2_of_cvss_never_comes_before_another(scores, score, version):
    for order in (scores, scores[::-1]):
        found = priority(None, order)
        assert (found.cvss, found.cvss_version) == (score, version)
        assert found.is_cvss_2 is (version == "2.0")


def test_the_version_2_is_displayed_last_and_named(tool, admin_client, make_token, client):
    scores = [cvss(9.8, "2.0"), cvss(5.0, "3.1", OTHER)]
    row = Vulnerability.objects.get(cve=AFFECTED)
    row.content = row.content | {"scores": scores}
    row.save()
    sections = admin_client.get(f"/installations/{tool.pk}/cves/").context["sections"]
    [result] = [item for item in sections["affected"] if item.cve == AFFECTED]
    assert [score["version"] for score in result.scores] == ["3.1", "2.0"]
    header = {"authorization": f"Bearer {make_token()}"}
    url = f"/api/v1/servers/{tool.server_id}/cves/"
    found = client.get(url, headers=header).json()["results"]
    assert {item["cve"]: item["cvss_version"] for item in found}[AFFECTED] == "3.1"


@pytest.mark.parametrize("scores", [[], [cvss(2.0)], [cvss(9.8)], None])
@pytest.mark.parametrize("epss", [None, (0.0, 0.0), (0.0, 0.96), (0.5, 0.99)])
@pytest.mark.parametrize("is_expired", [False, True])
def test_a_cve_known_to_be_exploited_is_always_urgent(epss, scores, is_expired):
    found = priority(epss, scores, is_expired, is_exploited=True)
    alone = priority(epss, scores, is_expired)
    assert found.level == 1
    # Its scores are still displayed.
    assert (found.epss, found.cvss, found.is_unreadable) == (
        alone.epss,
        alone.cvss,
        alone.is_unreadable,
    )
    # "No" and "not known" change nothing.
    for value in (False, None):
        assert priority(epss, scores, is_expired, value) == alone


def test_a_score_is_never_rounded_up():
    assert [percent(value) for value in (0.1, 0.09999, 1.0, 0.0, 0.00004)] == [
        "10%",
        "9.99%",
        "100%",
        "0%",
        "0%",
    ]


# File


def body(*rows, date="2026-12-28T12:03:10Z", comment=None, columns="cve,epss,percentile"):
    comment = comment or f"#model_version:v2026.06.15,score_date:{date}"
    return "\n".join([comment, columns, *rows, ""]).encode()


def test_file():
    found = feed.parse(body("CVE-2026-0001,0.10000,0.95000", "CVE-1999-0002,1e-05,0"), NOW)
    assert found.scores == {"CVE-2026-0001": (0.1, 0.95), "CVE-1999-0002": (0.00001, 0.0)}
    assert found.model == "v2026.06.15" and found.published_at.hour == 12
    assert feed.parse(body(date="2026-12-28T00:00:00+0000"), NOW).published_at.day == 28


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"<html>",
        b"\xff\xfe",
        body(comment="cve,epss,percentile"),
        body(columns="cve,percentile,epss"),
        body(date="yesterday"),
        body("CVE-2026-0001,0.1"),
        body("CVE-2026-0001,0.1,0.9,1"),
        body("CVE-2026-0001,nan,0.9"),
        body("CVE-2026-0001,1.1,0.9"),
        body("CVE-2026-0001,-0.1,0.9"),
        body("CVE-2026-0001,,0.9"),
        body("<b>,0.1,0.9"),
        body("CVE-2026-0001,0.1,0.9", "CVE-2026-0001,0.2,0.9"),
        body(date="2026-12-30T00:00:00Z"),
    ],
)
def test_a_file_that_is_not_understood_is_refused(content):
    with pytest.raises(feed.FeedError) as error:
        feed.parse(content, NOW)
    assert "<" not in str(error.value)


def test_a_compressed_file_is_unpacked(monkeypatch):
    packed = gzip.compress(body("CVE-2026-0001,0.1,0.9"))
    assert feed.unpacked(packed) == feed.unpacked(body("CVE-2026-0001,0.1,0.9"))
    for damaged in (packed[:-9], packed + b"x", packed[:12] + b"\xff" * 9):
        with pytest.raises(feed.FeedError, match="damaged"):
            feed.unpacked(damaged)
    monkeypatch.setattr(feed, "MAX_UNPACKED", 20)
    with pytest.raises(feed.FeedError, match="too large"):
        feed.unpacked(packed)


# Import


@pytest.fixture
def epss(db, monkeypatch):
    """Import these scores. `answers` contains what the site sends for each path."""
    answers, calls = {}, []
    monkeypatch.setattr(feed, "MIN_ENTRIES", 1)

    def fake(host, path, proxy, **limits):
        calls.append(path)
        assert limits["max_unpacked"] and limits["max_bytes"]
        answer = answers.get(path, NotFound("The site answered with the status 404.", 404))
        if isinstance(answer, Exception):
            raise answer
        return Response(answer)

    monkeypatch.setattr(importer, "fetch", fake)

    def do(rows=None, answer=None, age=0, missing=None):
        now = timezone.now()
        lines = [f"{cve},{score},{percentile}" for cve, (score, percentile) in (rows or {}).items()]
        answers.clear()
        if missing:
            answers.update({feed.path(day): missing for day in feed.days(now)[:age]})
        content = answer or body(*lines, date=f"{now - timedelta(days=age):%Y-%m-%dT%H:%M:%SZ}")
        answers[feed.path(feed.days(now)[age])] = content
        calls.clear()
        assert enqueue_alone(None, Job.Type.EPSS_IMPORT)
        assert run_next()
        return Job.objects.filter(type=Job.Type.EPSS_IMPORT).first()

    do.calls = calls
    return do


def test_import_replaces_every_score(epss):
    assert epss({"CVE-2026-0001": (0.2, 0.9), "CVE-2026-0002": (0.1, 0.8)}).status == "done"
    job = epss({"CVE-2026-0002": (0.3, 0.9), "CVE-2026-0003": (0.1, 0.8)})
    assert job.message == f"EPSS: 2 scores, published on {timezone.now():%Y-%m-%d}."
    assert dict(Epss.objects.values_list("cve", "score")) == {
        "CVE-2026-0002": 0.3,
        "CVE-2026-0003": 0.1,
    }


def test_the_file_of_the_day_before_is_used(epss):
    assert epss({"CVE-2026-0001": (0.2, 0.9)}, age=2).status == "done"
    assert len(epss.calls) == 3 and all(re.search(r"\d{4}-\d\d-\d\d", path) for path in epss.calls)


@pytest.mark.parametrize("status", [403, 404])
def test_a_file_that_is_not_published_yet(epss, status):
    error = Refused(f"The site answered with the status {status}.", status)
    job = epss({"CVE-2026-0001": (0.2, 0.9)}, age=1, missing=error)
    today = feed.days(timezone.now())[0]
    text = f"The file of {today} is not available yet (status {status})."
    assert job.status == "done" and job.message.endswith(text)
    assert "answered" not in job.message and not EpssFile.objects.get().failure
    with translation.override("fr"):
        assert f"Le fichier du {today} n’est pas encore disponible (statut {status})." in tr(
            job.message
        )


@pytest.mark.parametrize("status", [403, 404])
def test_no_file_at_all_is_a_failure(epss, status):
    error = Refused(f"The site answered with the status {status}.", status)
    job = epss(answer=error)
    epss.calls.clear()
    assert job.status == "failed" and "not available yet" not in job.message
    assert "No file of the last days" in job.message and "404" in job.message
    assert EpssFile.objects.get().failure


def test_a_site_that_publishes_nothing_new_is_a_failure(epss):
    for days, status in ((6, "done"), (8, "failed")):
        date = timezone.now() - timedelta(days=days)
        EpssFile.objects.all().delete()
        content = body("CVE-2026-0001,0.2,0.9", date=f"{date:%Y-%m-%dT%H:%M:%SZ}")
        job = epss(answer=content)
        assert (job.status, Epss.objects.count()) == (status, 1)
        assert bool(EpssFile.objects.get().failure) == (status == "failed")
    assert f"published on {date:%Y-%m-%d}" in job.message


def test_another_status_makes_the_day_before_tried_and_is_told(epss):
    error = Refused("The site answered with the status 503.")
    job = epss({"CVE-2026-0001": (0.2, 0.9)}, age=1, missing=error)
    assert job.status == "done" and len(epss.calls) == 2 and "503" in job.message


def test_a_compressed_answer(epss):
    now = timezone.now()
    packed = gzip.compress(body("CVE-2026-0001,0.1,0.9", date=f"{now:%Y-%m-%dT%H:%M:%SZ}"))
    assert epss(answer=packed).status == "done" and Epss.objects.count() == 1


def test_an_interrupted_job_saves_nothing(epss, monkeypatch):
    def late(content, now):
        Job.objects.update(status=Job.Status.INTERRUPTED)
        return parse(content, now)

    parse = feed.parse
    monkeypatch.setattr(feed, "parse", late)
    assert epss({"CVE-2026-0001": (0.2, 0.9)}).status == "interrupted"
    assert not Epss.objects.exists() and not EpssFile.objects.exists()


@pytest.mark.parametrize(
    ("answer", "tries", "message"),
    [
        (InternetError("The proxy refused the username or password."), 1, "username"),
        (NotFound("The site answered with the status 404.", 404), 3, "404"),
        (b"<html>", 1, "expected format"),
    ],
)
def test_a_failure_keeps_the_scores(epss, client, make_user, answer, tries, message):
    epss({"CVE-2026-0001": (0.2, 0.9)})
    job = epss(answer=answer)
    assert job.status == "failed" and message in job.message and len(epss.calls) == tries
    assert Epss.objects.count() == 1
    client.force_login(make_user("eve", Role.ADMIN))
    page = client.get("/cves/scores/").content.decode()
    assert "Known to be exploited, or score of 10% or more" in page  # the rule of P1
    assert message in page and "The former scores are kept." in page and "Import now" in page


def test_an_incomplete_or_older_file_is_refused(epss):
    rows = {f"CVE-2026-{number}": (0.2, 0.9) for number in range(1000, 1020)}
    epss(rows)
    assert epss(dict(list(rows.items())[:17])).status == "failed"
    assert "older" in epss(rows, age=1).message
    assert Epss.objects.count() == 20 and EpssFile.objects.get().entries == 20
    assert epss(dict(list(rows.items())[:18])).status == "done"


def test_the_real_file_has_a_minimum_size():
    assert feed.refusal(0, 99_999) and not feed.refusal(0, 100_000)


# Pages


def priorities_in(page):
    return re.findall(r'data-label="Priority"><span class="badge \w+">([\w ]+)', page)


def test_a_late_score_updates_the_priority(tool, epss, show):
    page, detail = show(tool)
    assert "P1 urgent" not in page + detail
    for text in (page, detail):
        assert (
            "EPSS scores have never been imported" in text
            and "only the CVEs known to be exploited can be P1" in text
        )
    epss({AFFECTED: (0.5, 0.99)})
    page, detail = show(tool)
    assert "<strong>P1 urgent: 1</strong>" in page and '">P1 urgent</span>' in detail
    assert "EPSS 50%, percentile 99%" in detail and "never been imported" not in detail
    epss({AFFECTED: (0.01, 0.96)})
    page, detail = show(tool)
    assert "P2 high: 1" in page and "P1 urgent" not in page + detail


def test_the_lists_follow_the_priority(tool, epss, show):
    """All of them are in the same list."""
    Result.objects.update(kind="affected", reason="")
    Result.objects.create(
        checked=Result.objects.first().checked,
        cve="CVE-2026-0900",
        kind="affected",
        opened_at=timezone.now(),
    )
    scores = {AFFECTED: (0.5, 0.99), AUTHOR: (0.0, 0.8), "CVE-2026-0900": (0.0, 0.0)}
    epss(scores)
    assert priorities_in(show(tool)[1]) == ["P1 urgent", "P3 medium", "Not scored", "P4 low"]


def test_the_numbers_do_not_contain_the_unimportant_cves(client, make_user, epss):
    now = timezone.now()
    server = Server.objects.create(name="web-1", address="192.0.2.1", release="debian:trixie")
    row = server.installations.create(
        component=Component.objects.create(name="tool"),
        origin="package",
        name="tool",
        version="1.0",
        full_version="1.0-1",
        source_package="tool",
        source_version="1.0-1",
        provider="distribution",
        first_seen=now,
        last_seen=now,
    )
    package = CheckedPackage.objects.create(
        release=server.release,
        package="tool",
        version="1.0-1",
        seen_at=now,
        imported_at=now,
        dated_at=now,
        rules=RULES,
    )
    for number in (1, 2):
        package.findings.create(
            cve=f"CVE-2026-000{number}", kind="open", is_minor=number == 2, opened_at=now
        )
    epss({"CVE-2026-0001": (0.5, 0.99), "CVE-2026-0002": (0.5, 0.99)})
    client.force_login(make_user("eve", Role.VIEWER))
    for url in (f"/servers/{server.pk}/", f"/installations/{row.pk}/cves/"):
        page = client.get(url).content.decode()
        assert "1 unimportant" in page and "P1 urgent: 1<" in page


def test_a_cve_without_a_score_is_never_low(tool, epss, show):
    epss({"CVE-1999-0001": (0.0, 0.0)})
    page, detail = show(tool)
    assert "Not scored: 3" in page and "P4 low" not in page + detail
    assert priorities_in(detail) == ["Not scored"] * 3


def test_a_score_that_could_not_be_read_is_signalled(tool, epss, show, mark):
    epss({AUTHOR: (0.5, 0.99)})
    Vulnerability.objects.filter(cve__in=[AFFECTED, AUTHOR]).update(content=None)
    page, _ = mark(tool, AFFECTED, reason="short")
    assert "Not scored (its CVSS score could not be read)" in page
    page, detail = show(tool)
    assert detail.count("The CVSS score could not be read") == 2
    assert "P1 urgent: 1" in page and "Not scored: 2" in page


def test_a_marked_cve_displays_its_current_score(tool, epss, show, mark):
    epss({AFFECTED: (0.01, 0.96)})
    mark(tool, AFFECTED)
    assert "EPSS 1%, percentile 96%" in show(tool)[1].split("Not concerned: 1")[1]


def test_the_numbers_do_not_contain_the_marked_cves(tool, epss, show, mark):
    epss({AFFECTED: (0.5, 0.99), AUTHOR: (0.6, 0.99)})
    mark(tool, AFFECTED)
    page, detail = show(tool)
    assert "P1 urgent: 1" in page and "1 marked as not concerned" in page
    assert "Not scored: 1" in page


def test_a_mark_is_in_question_when_the_cve_becomes_p1(tool, epss, show, mark):
    epss({AFFECTED: (0.05, 0.94), AUTHOR: (0.5, 0.99), REVIEW: (0.01, 0.1)})
    for cve in (AFFECTED, AUTHOR, REVIEW):
        mark(tool, cve)
    assert active() == [AFFECTED, AUTHOR, REVIEW]
    epss({AFFECTED: (0.1, 0.94), AUTHOR: (0.9, 0.99), REVIEW: (0.09, 0.99)})
    page, detail = show(tool)  # open at once, before the worker
    assert "P1 urgent: 1" in page and "became P1 urgent since the decision" in detail
    review()
    assert active() == [AUTHOR, REVIEW]  # already P1, and now P2
    assert "became P1" in Exemption.objects.get(cve=AFFECTED).closing_reason


def test_the_confirmation_says_it(tool, epss, mark):
    epss({AFFECTED: (0.5, 0.99)})
    page, _ = mark(tool, AFFECTED)
    assert "Affected, P1 urgent" in page and "becomes P2 or P3, stays marked" in page


def test_a_priority_that_changed_since_the_page_is_not_confirmed(tool, epss, client, mark):
    page, _ = mark(tool, AFFECTED, reason="short")
    seen = re.search(r'name="seen" value="(\w+)"', page)[1]
    epss({AFFECTED: (0.5, 0.99)})
    _, response = mark(tool, AFFECTED, seen=seen)
    assert response.status_code == 200 and active() == []


def test_old_scores_never_say_that_a_cve_is_low(tool, epss, show):
    epss({cve: (0.0, 0.0) for cve in (AFFECTED, AUTHOR, REVIEW)})
    assert "P4 low: 3" in show(tool)[0]
    EpssFile.objects.update(published_at=timezone.now() - timedelta(days=31))
    for page in show(tool):
        assert "Not scored: 3" in page and "P4 low" not in page
        assert "more than 7 days old" in page and "After 30 days" in page


def test_old_scores_are_signalled(epss, client, make_user):
    client.force_login(make_user("bob", Role.ADMIN))
    assert "never been imported" in client.get("/cves/scores/").content.decode()
    epss({AFFECTED: (0.5, 0.99)})
    assert "more than 7 days old" not in client.get("/cves/scores/").content.decode()
    EpssFile.objects.update(published_at=timezone.now() - timedelta(days=8))
    page = client.get("/cves/scores/").content.decode()
    assert "more than 7 days old" in page and "Import now" in page


def test_the_explanation_follows_the_rules():
    assert [priority.level for priority, _ in EXPLANATION] == [1, 2, 3, 4, None]
    for (level, text), (epss, percentile) in zip(
        EXPLANATION[:3], ((0.1, 0), (0, 0.95), (0, 0.8)), strict=True
    ):
        assert int(re.search(r"(\d+)%", text)[1]) == round(100 * (epss or percentile))
        assert level_of(epss, percentile, None) == level.level
    for text, cvss in ((EXPLANATION[1][1], 9), (EXPLANATION[2][1], 7)):
        assert f"CVSS of {cvss} or more" in text
        assert level_of(None, None, cvss) < level_of(None, None, cvss - 0.1)


def test_an_exploited_cve_is_urgent_on_the_pages(tool, epss, show):
    epss({AFFECTED: (0.0, 0.1)})
    assert "P1 urgent" not in show(tool)[1]
    row = Vulnerability.objects.get(cve=AFFECTED)
    row.content["exploited"] = "2026-12-20"
    row.save()
    page, detail = show(tool)
    assert "P1 urgent: 1" in page and "Known to be exploited" in detail
    row.content = None  # not readable: not known, so only its scores count
    row.save()
    page, detail = show(tool)
    assert "P1 urgent" not in page and "P4 low: 1" in page
    assert detail.count("It is not known if it is exploited.") == 1
    row.is_exploited_apart = True
    row.save()
    page, detail = show(tool)
    assert "P1 urgent: 1" in page and "Known to be exploited" in detail
    assert "It is not known if it is exploited." not in detail


def test_old_data_of_the_nvd_can_hide_an_exploited_cve(tool, epss, show):
    epss({AFFECTED: (0.0, 0.1)})
    warning = "The data of the NVD is more than one day old"
    assert all(warning not in page for page in show(tool))
    State.objects.update(covered_until=timezone.now() - timedelta(days=8))
    assert all(warning in page for page in show(tool))
