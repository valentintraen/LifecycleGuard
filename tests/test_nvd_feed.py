import gzip
import io
import json
import tracemalloc
from datetime import UTC, datetime

import pytest

from nvd import feed
from nvd.feed import FeedError, Mismatch

from .nvd_files import CPE, FULL, cve, meta, packed, text

NOW = datetime(2026, 12, 27, 12, tzinfo=UTC)


def read(body):
    return list(feed.read(io.BytesIO(packed(body))))


# Description of a file


def test_meta():
    body = b"hello"
    found = feed.parse_meta(meta(body), NOW)
    assert found.published_at == datetime(2026, 12, 27, 8, tzinfo=UTC)
    assert found.size == 5
    feed.check(io.BytesIO(packed(body)), found)


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>",
        b"\xff",
        meta(b"x", size="-1"),
        meta(b"x", size="0"),
        meta(b"x", size="9999999999999"),
        meta(b"x", sha256="abc"),
        meta(b"x", published="yesterday"),
        meta(b"x", published="2026-12-27T03:00:00"),
        meta(b"x", published="2027-12-27T03:00:00Z"),
        meta(b"x", published="0001-01-01T00:00:00+05:00"),
    ],
)
def test_wrong_meta_is_refused(body):
    with pytest.raises(FeedError):
        feed.parse_meta(body, NOW)


# First reading: the whole file is intact


@pytest.mark.parametrize(
    "file",
    [
        packed(b"hellp"),
        packed(b"hello!"),
        packed(b"hell"),
        packed(b"hello")[:-4],
        packed(b"hello")[:12],
        packed(b"hello") + b"more",
        b"hello",
        b"",
        packed(b"x" * 50_000_000),
    ],
    ids=["other", "longer", "shorter", "cut", "cut-early", "more", "plain", "empty", "bomb"],
)
def test_damaged_file_is_refused(file):
    with pytest.raises(Mismatch):
        feed.check(io.BytesIO(file), feed.parse_meta(meta(b"hello"), NOW))


# Second reading: one CVE at a time


def test_read_whatever_the_size_of_the_blocks(monkeypatch):
    cves = [cve(f"CVE-2024-{n:04}", note='é]}, [{\\"' * n) for n in range(1, 40)]
    for size in (1, 7, 100, 10**6):
        monkeypatch.setattr(feed, "CHUNK", max(size, 300) if size > 1 else 301)
        monkeypatch.setattr(feed, "_blocks", lambda file, size=size: _cut(file, size))
        assert read(text(*cves)) == cves
    assert read(text()) == []


def _cut(file, size):
    body = gzip.decompress(file.read())
    return (body[start : start + size] for start in range(0, len(body), size))


def test_memory_does_not_depend_on_the_size_of_the_file():
    def peak(number):
        file = io.BytesIO(packed(text(*[cve(note="x" * 2000)] * number)))
        tracemalloc.start()
        assert sum(1 for _ in feed.read(file)) == number
        result = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        return result

    small, large = peak(1000), peak(10_000)  # 2 MB and 20 MB
    assert large < 1.2 * small < 10_000_000


GOOD = text(cve(), cve("CVE-2024-0002"))


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"[]",
        b"<html>",
        text(cve(), format="Other"),
        text(cve(), version="3.0"),
        text(cve(), total=2),
        text(cve(), total="x"),
        GOOD[:-20],
        GOOD.replace(b'}}, {"cve"', b'}} x {"cve"'),
        GOOD.replace(b'{"cve": {', b'{"other": {'),
        GOOD.replace(b"A fault", b"\xff fault"),
        text(cve(note="NEST")).replace(b'"NEST"', b"[" * 100_000 + b"]" * 100_000),
        b"x" * 2_000_000,
    ],
)
def test_wrong_file_is_refused(body):
    with pytest.raises(FeedError):
        read(body)


def test_entry_that_never_ends_is_refused(monkeypatch):
    monkeypatch.setattr(feed, "MAX_ENTRY", 1_000_000)
    with pytest.raises(FeedError, match="too large"):
        read(text(cve(note="x" * 3_000_000)))


# A CVE


def test_parse():
    entry = feed.parse(cve(**FULL))
    assert (entry.cve, entry.status, entry.description) == ("CVE-2024-0001", "Analyzed", "A fault.")
    assert entry.modified_at == datetime(2026, 12, 1, 10, tzinfo=UTC)
    [configuration] = entry.content["configurations"]
    assert configuration["operator"] == "AND"
    assert configuration["nodes"][0]["matches"] == [
        {
            "vulnerable": True,
            "criteria": CPE,
            "versionStartIncluding": "1.0",
            "versionEndExcluding": "1.4",
        }
    ]
    [product] = entry.content["affected"]
    assert (product["vendor"], product["versions"][0]["lessThan"]) == ("Example", "1.4")
    assert "repo" not in product
    [score] = entry.content["scores"]
    assert (score["score"], score["type"]) == (9.8, "Secondary")
    assert entry.content["exploited"] == "2026-01-02"


def test_without_product_or_score():
    """Nothing is invented: a later comparison sees that they are missing."""
    empty = {"configurations": [], "affected": [], "scores": [], "exploited": ""}
    assert feed.parse(cve(status="Deferred")).content == empty


@pytest.mark.parametrize(
    "change",
    [
        {"configurations": {}, "affected": 3},
        {"configurations": [{}]},
        {"configurations": [{"nodes": [{"cpeMatch": [{"criteria": CPE}]}]}]},
        {"affected": [{"affectedData": [{"vendor": ["x"]}]}]},
        {"affected": [{"affectedData": [{"versions": ["1.0"]}]}]},
        {"metrics": {"cvssMetricV31": [{"source": "x", "type": "x"}]}},
        {"metrics": []},
        {"cisaExploitAdd": 1},
    ],
)
def test_content_that_cannot_be_read_is_told(change):
    entry = feed.parse(cve(**change))
    assert entry.content is None and entry.status == "Analyzed"


@pytest.mark.parametrize("score", [11, -1, "9.8", None, True, float("nan")])
def test_wrong_score_is_not_read_as_a_low_one(score):
    metrics = json.loads(json.dumps(FULL["metrics"]))
    metrics["cvssMetricV31"][0]["cvssData"]["baseScore"] = score
    assert feed.parse(cve(metrics=metrics)).content is None


@pytest.mark.parametrize(
    "change",
    [
        {"id": "CVE-24-1"},
        {"id": None},
        {"id": "CVE-2024-0001; x"},
        {"vulnStatus": ""},
        {"vulnStatus": 3},
        {"lastModified": "x"},
        {"descriptions": None},
    ],
)
def test_cve_without_identity_refuses_the_file(change):
    with pytest.raises(FeedError):
        feed.parse(cve(**change))


def test_characters_that_the_database_refuses():
    descriptions = [{"lang": "en", "value": "a\0b\ud800c"}]
    affected = [{"affectedData": [{"vendor": "\0"}]}]
    entry = feed.parse(cve(descriptions=descriptions, affected=affected))
    assert "\0" not in entry.description + entry.content["affected"][0]["vendor"]
    entry.description.encode()


def test_who_wrote_each_table():
    group = FULL["affected"][0]
    affected = [group, group | {"source": "copy@example.com"}]
    entry = feed.parse(cve(affected=affected, sourceIdentifier="security@example.com"))
    assert [item["is_author"] for item in entry.content["affected"]] == [True, False]
    # Not known: nothing is said.
    entry = feed.parse(cve(affected=affected))
    assert all("is_author" not in item for item in entry.content["affected"])
