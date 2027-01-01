"""Rules of the EOL state: *supported* is never a default."""

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta

import pytest

from lifecycle.state import (
    Dates,
    Phase,
    Source,
    State,
    add_months,
    cycle_of,
    evaluate,
    for_provider,
)

TODAY = date(2026, 12, 27)
NOW = datetime(2026, 12, 27, 12, tzinfo=UTC)
DAY = timedelta(days=1)


def dates(ended=False, day=date(2030, 1, 1), age=DAY, **phases):
    source = Source("MySQL", confirmed_at=NOW - age, published_at=NOW - age)
    return Dates(source, {"eol": Phase("Extended Support", ended, day), **phases})


def state(*args, basis="eol", **fields):
    return evaluate(dates(*args, **fields), basis, NOW)


# Version and cycle


@pytest.mark.parametrize(
    ("version", "cycles", "expected"),
    [
        ("3.11.2", ["3.1", "3.11", "3"], "3.11"),
        ("3.11.2", ["3.1"], None),
        ("10.1", ["1"], None),
        ("16.4", ["16", "15"], "16"),
        ("9.6.24", ["9", "9.6"], "9.6"),
        ("9.2p1", ["9.2"], "9.2"),
        ("8.0.36-28", ["8.0", "8.4"], "8.0"),
        ("v3.3", ["3.3"], "3.3"),
        ("16-alpine", ["16"], "16"),
        ("6.12.48+deb13-amd64", ["6.12"], "6.12"),
        ("24.04", ["24.04", "24.10"], "24.04"),
        ("3", ["3.11", "3.12"], None),  # not precise enough
        ("1.8.0_392", ["8"], None),
        ("latest", ["8"], None),
        ("", ["8"], None),
        ("1.0.2", ["1.0", "1-0"], None),  # two cycles are as precise
        ("8.0.1", [], None),
    ],
)
def test_cycle_of_a_version(version, cycles, expected):
    assert cycle_of(version, cycles) == expected


# Dates


@pytest.mark.parametrize(
    ("start", "expected"),
    [
        (date(2026, 12, 27), date(2027, 6, 27)),
        (date(2026, 8, 31), date(2027, 2, 28)),
        (date(2027, 8, 31), date(2028, 2, 29)),
        (date(2026, 3, 31), date(2026, 9, 30)),
    ],
)
def test_six_months(start, expected):
    assert add_months(start, 6) == expected


@pytest.mark.parametrize(
    ("day", "expected"),
    [
        (TODAY - DAY, State.ENDED),
        (TODAY, State.ENDED),
        (TODAY + DAY, State.ENDING),
        (date(2027, 6, 27), State.ENDING),
        (date(2027, 6, 28), State.SUPPORTED),
    ],
)
def test_boundaries(day, expected):
    # Published before every date, so that the flag is consistent.
    found = state(day=day, age=timedelta(days=3))
    assert (found.state, found.date) == (expected, day)


def test_ended_without_a_date():
    found = state(ended=True, day=None)
    assert (found.state, found.date) == (State.ENDED, None)
    assert "date is not published" in found.reason


def test_not_ended_without_a_date_is_only_true_at_the_publication():
    found = state(ended=False, day=None)
    assert found.state == State.UNKNOWN
    assert found.reason == "Not ended on 2026-12-26, when the data was published: no date is known."


@pytest.mark.parametrize(
    ("ended", "day"),
    [
        (None, None),
        (True, date(2030, 1, 1)),  # ended, but later
        (False, date(2020, 1, 1)),  # not ended, but the date was past
    ],
)
def test_missing_or_contradictory_data_is_unknown(ended, day):
    found = state(ended=ended, day=day)
    assert found.state == State.UNKNOWN and found.reason


# Age of the data


@pytest.mark.parametrize(
    ("day", "age", "expected"),
    [
        (date(2030, 1, 1), timedelta(days=30), State.SUPPORTED),
        (date(2030, 1, 1), timedelta(days=30, seconds=1), State.UNKNOWN),
        (date(2027, 3, 1), timedelta(days=60), State.ENDING),
        (date(2026, 12, 1), timedelta(days=60), State.ENDED),
    ],
)
def test_supported_expires_after_thirty_days(day, age, expected):
    assert state(day=day, age=age).state == expected


@pytest.mark.parametrize(
    ("confirmed", "published"), [(0, 31), (31, 0), (0, None)], ids=["published", "imported", "no"]
)
def test_the_oldest_of_import_and_publication_counts(confirmed, published):
    published_at = None if published is None else NOW - timedelta(days=published)
    source = Source("MySQL", NOW - timedelta(days=confirmed), published_at)
    found = evaluate(Dates(source, {"eol": Phase("", False, date(2030, 1, 1))}), "eol", NOW)
    assert found.state == State.UNKNOWN


def test_date_entered_by_a_person_does_not_expire():
    source = Source("", confirmed_at=NOW - timedelta(days=400), is_manual=True)
    found = evaluate(Dates(source, {"eol": Phase("", None, date(2030, 1, 1))}), "eol", NOW)
    assert found.state == State.SUPPORTED


# Choice of the date

DEBIAN_12 = {
    "eoas": Phase("Debian Security Support", True, date(2026, 7, 11)),
    "eol": Phase("Debian LTS", False, date(2028, 6, 30)),
    "eoes": Phase("ELTS", False, date(2033, 6, 30)),
}


def test_debian_uses_lts_and_tells_that_standard_support_ended():
    found = evaluate(Dates(dates().source, DEBIAN_12), "eol", NOW)
    assert (found.state, found.date, found.support) == (
        State.SUPPORTED,
        date(2028, 6, 30),
        "Debian LTS",
    )
    assert found.note == "Debian Security Support ended on 2026-07-11."


def test_standard_date_can_be_chosen():
    found = evaluate(Dates(dates().source, DEBIAN_12), "eoas", NOW)
    assert (found.state, found.date) == (State.ENDED, date(2026, 7, 11))
    assert found.support == "Debian Security Support"
    assert found.note == "Debian LTS ends on 2028-06-30."


def test_no_note_before_the_end_of_standard_support():
    phases = {**DEBIAN_12, "eoas": Phase("Debian Security Support", False, date(2028, 8, 9))}
    assert evaluate(Dates(dates().source, phases), "eol", NOW).note == ""


def test_chosen_support_that_does_not_exist_is_unknown():
    found = state(basis="eoes")
    assert found.state == State.UNKNOWN and found.reason


# Distribution packages

SYSTEM = evaluate(Dates(Source("Debian", NOW, NOW), DEBIAN_12), "eol", NOW)


def test_distribution_package_follows_its_system():
    """Go 1.24 was dropped by its project, but Debian still maintains its package."""
    found = for_provider("distribution", state(ended=True, day=date(2026, 2, 10)), SYSTEM, "13")
    assert (found.state, found.follows, found.date) == (State.SUPPORTED, "Debian 13", SYSTEM.date)
    assert found.note.startswith("Debian Security Support ended on 2026-07-11.")
    assert "The project itself ended on 2026-02-10 (dates of MySQL)." in found.note


def test_distribution_package_of_an_unknown_system_is_unknown():
    project = replace(state(), cycle="8.0", latest="8.0.30")
    found = for_provider("distribution", project, None, "")
    assert (found.cycle, found.latest) == ("8.0", "8.0.30")
    assert found.state == State.UNKNOWN and "system" in found.reason


def test_ended_system_ends_its_packages():
    system = evaluate(Dates(Source("Debian", NOW, NOW), DEBIAN_12), "eoas", NOW)
    assert for_provider("distribution", state(), system, "12").state == State.ENDED


def test_other_repository_uses_the_project():
    project = state(ended=True, day=date(2026, 2, 10))
    assert for_provider("other", project, SYSTEM, "13") == project


@pytest.mark.parametrize(
    ("day", "expected"),
    [
        (date(2026, 2, 10), State.UNKNOWN),
        (date(2027, 2, 10), State.ENDING),
        (date(2030, 1, 1), State.SUPPORTED),
    ],
)
def test_uncertain_origin(day, expected):
    found = for_provider("", state(ended=day < TODAY, day=day), SYSTEM, "13")
    assert found.state == expected
    if expected == State.UNKNOWN:
        assert found.reason == (
            "The project ended on 2026-02-10, but another party may still maintain this software."
        )
