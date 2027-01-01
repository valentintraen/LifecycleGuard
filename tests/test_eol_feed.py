"""Reading of the data of endoflife.date, which is untrusted."""

import copy
import json
from datetime import UTC, date, datetime

import pytest
from django.conf import settings

from lifecycle.feed import FeedError, parse

RECORDED = (settings.BASE_DIR / "tests" / "data" / "endoflife.json").read_bytes()
NOW = datetime(2026, 12, 27, 12, tzinfo=UTC)
CYCLE = {"name": "2", "releaseDate": "2025-01-31", "isEol": False, "eolFrom": "2030-01-31"}
CYCLE |= {"isEoas": False, "eoasFrom": "2028-01-31", "isEoes": None, "eoesFrom": None}
PRODUCT = {
    "name": "app",
    "label": "App",
    "aliases": ["the-app"],
    "labels": {"eoas": "Active Support", "eol": "LTS", "eoes": None, "discontinued": None},
    "identifiers": [{"type": "purl", "id": "pkg:deb/debian/app"}],
    "releases": [CYCLE],
}
FEED = {
    "schema_version": "1.2.1",
    "generated_at": "2026-12-27T00:07:44+00:00",
    "total": 2,
    "result": [PRODUCT, PRODUCT | {"name": "other"}],
}


def read(feed):
    return parse(json.dumps(feed).encode(), NOW)


def with_product(**fields):
    return FEED | {"result": [PRODUCT | fields, PRODUCT | {"name": "other"}]}


def with_cycle(**fields):
    return with_product(releases=[CYCLE | fields])


def test_recorded_answer():
    feed = parse(RECORDED, NOW)
    assert feed.generated_at == datetime(2026, 12, 27, 0, 7, 44, tzinfo=UTC)
    assert len(feed.products) == 57 and feed.invalid == {}
    postgresql = next(product for product in feed.products if product.name == "postgresql")
    assert postgresql.label == "PostgreSQL" and "postgres" in postgresql.aliases
    assert "pkg:docker/library/postgres" in postgresql.identifiers
    cycle = next(cycle for cycle in postgresql.cycles if cycle.name == "16")
    assert (cycle.is_eol, cycle.eol_date) == (False, date(2028, 11, 9))


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<html>Maintenance</html>",
        b"\xff\xfe",
        b"[]",
        b"null",
        b"[" * 200_000,
        json.dumps(FEED).encode()[:-3],
        json.dumps(FEED).replace('"total": 2', '"total": NaN').encode(),
    ],
    ids=["empty", "html", "bytes", "list", "null", "nested", "truncated", "nan"],
)
def test_unreadable_answer_is_refused(body):
    with pytest.raises(FeedError):
        parse(body, NOW)


@pytest.mark.parametrize(
    "change",
    [
        {"schema_version": "2.0.0"},
        {"schema_version": None},
        {"total": 3},
        {"total": 0, "result": []},
        {"total": True, "result": [PRODUCT]},
        {"result": {}},
        {"generated_at": "2026-12-27T00:07:44"},  # without a time zone
        {"generated_at": "2026-12-30T00:00:00+00:00"},  # in the future
        {"generated_at": 1},
        {"result": [PRODUCT, PRODUCT]},  # twice the same
    ],
    ids=str,
)
def test_wrong_envelope_is_refused(change):
    with pytest.raises(FeedError):
        read(FEED | change)


@pytest.mark.parametrize("key", FEED)
def test_missing_envelope_field_is_refused(key):
    with pytest.raises(FeedError):
        read({name: value for name, value in FEED.items() if name != key})


@pytest.mark.parametrize(
    "feed",
    [
        with_product(label=""),
        with_product(label="x" * 201),
        with_product(label="a\x00b"),
        with_product(label="a\nb"),
        with_product(label="\ud800"),
        with_product(label=["App"]),
        with_product(aliases="app"),
        with_product(aliases=[1]),
        with_product(aliases=["../x"]),
        with_product(identifiers=[1]),
        with_product(identifiers=[{"type": "purl"}]),
        with_product(identifiers=[{"type": "purl", "id": "x" * 301}]),
        with_product(labels=None),
        with_product(labels={"eol": 1}),
        with_product(labels={"eoas": "a\nb"}),
        with_product(labels={"eoes": "x" * 101}),
        with_cycle(isEoas="false"),
        with_cycle(eoasFrom="soon"),
        with_cycle(isEoes=0),
        with_cycle(eoesFrom=1),
        with_product(releases={}),
        with_product(releases=[1]),
        with_product(releases=[CYCLE] * 2),
        with_product(releases=[CYCLE | {"name": str(n)} for n in range(1001)]),
        with_cycle(name=""),
        with_cycle(name=2),
        with_cycle(name="x" * 101),
        with_cycle(isEol=None),
        with_cycle(isEol="false"),
        with_cycle(isEol=0),
        with_cycle(eolFrom="soon"),
        with_cycle(eolFrom="2030-13-01"),
        with_cycle(eolFrom="20300131"),
        with_cycle(eolFrom=True),
        with_cycle(releaseDate=20300131),
        with_product(releases=[{key: CYCLE[key] for key in CYCLE if key != "eolFrom"}]),
        with_product(releases=[{key: CYCLE[key] for key in CYCLE if key != "isEol"}]),
    ],
)
def test_wrong_product_is_reported_and_the_others_are_read(feed):
    result = read(feed)
    assert [product.name for product in result.products] == ["other"]
    assert list(result.invalid) == ["app"] and result.invalid["app"]


@pytest.mark.parametrize("name", ["", "a b", "../x", "<b>", "x" * 101, None, 3, "A\n"])
def test_product_without_a_usable_name_refuses_everything(name):
    """It could be any product, including one that is followed."""
    with pytest.raises(FeedError):
        read(with_product(name=name))


def test_missing_dates_stay_missing():
    [product, _] = read(with_cycle(eolFrom=None, releaseDate=None)).products
    assert (product.cycles[0].eol_date, product.cycles[0].release_date) == (None, None)


def test_three_supports_of_debian():
    debian = next(p for p in parse(RECORDED, NOW).products if p.name == "debian")
    assert debian.labels == {"eoas": "Debian Security Support", "eol": "Debian LTS", "eoes": "ELTS"}
    cycle = next(cycle for cycle in debian.cycles if cycle.name == "12")
    assert (cycle.is_eoas, cycle.eoas_date) == (True, date(2026, 7, 11))
    assert (cycle.is_eol, cycle.eol_date) == (False, date(2028, 6, 30))
    assert (cycle.is_eoes, cycle.eoes_date) == (False, date(2033, 6, 30))


def test_support_that_is_not_published_stays_unknown():
    [product, _] = read(with_cycle(isEoas=None, eoasFrom=None)).products
    assert (product.cycles[0].is_eoas, product.cycles[0].eoas_date) == (None, None)
    assert product.labels == {"eoas": "Active Support", "eol": "LTS"}


def test_unused_fields_are_ignored():
    feed = copy.deepcopy(FEED) | {"new": 1}
    feed["result"][0] |= {"links": {"html": "javascript:alert(1)"}, "versionCommand": "rm -rf /"}
    feed["result"][0]["releases"][0]["custom"] = {"x": "<script>"}
    assert "script" not in repr(read(feed))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ({"name": "2.4.1", "date": "2026-11-16", "link": "x"}, ("2.4.1", date(2026, 11, 16))),
        ({"name": "2.4.1", "date": None}, ("2.4.1", None)),
        ({"name": "2.4.1"}, ("2.4.1", None)),
        (None, ("", None)),
        ("2.4.1", ("", None)),
        ({"name": "x" * 101}, ("", None)),
        ({"name": "2.4\n1"}, ("", None)),
        ({"name": "2.4.1", "date": "2026-13-01"}, ("2.4.1", None)),
        ({"date": "2026-11-16"}, ("", None)),
    ],
)
def test_a_wrong_last_version_never_refuses_the_dates(value, expected):
    feed = read(with_cycle(latest=value))
    cycle = feed.products[0].cycles[0]
    assert not feed.invalid and cycle.eol_date == date(2030, 1, 31)
    assert (cycle.latest, cycle.latest_date) == expected
