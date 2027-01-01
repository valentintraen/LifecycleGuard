"""Geometry of the charts, and questions of the dashboards: pure functions."""

import datetime as dt

import pytest

from catalog.pins import MAX_PINS, Pin, answer, applies_to, follows, parse
from dashboards import charts
from dashboards.charts import Part, Period, Span
from lifecycle.state import is_last


def number(text):
    return float(text.removesuffix("%"))


def test_the_parts_of_a_whole_fill_the_width():
    parts = [Part("a", 1, "x"), Part("b", 0, "y"), Part("c", 9999, "z")]
    chart = charts.share(parts)
    assert chart["total"] == 10000
    first, empty, last = chart["parts"]
    assert number(first.width) > 0.9 and number(empty.width) == 0  # a small one is visible
    assert number(last.x) + number(last.width) == pytest.approx(100, abs=0.01)
    # Neither nothing nor everything.
    assert (first.share, empty.share, last.share) == ("<1%", "0%", ">99%")
    assert charts.share([Part("a", 0, "x")]) is None


def test_a_ranking_has_one_scale():
    rows = [
        ("a", "/a", [Part("p", 4, "x"), Part("q", 4, "y")], 0),
        ("b", "/b", [Part("p", 2, "x")], 7),
    ]
    first, second = charts.ranking([*rows, ("c", "/c", [Part("p", 0, "x")], 0)])
    assert sum(number(part.width) for part in first["parts"]) == pytest.approx(100)
    assert number(second["parts"][0].width) == pytest.approx(25)
    assert charts.ranking([]) == []
    assert (first["apart"], second["apart"]) == (0, 7)
    # Nothing but CVEs counted apart: the line stays, with their number.
    [alone] = charts.ranking([("d", "/d", [Part("p", 0, "x")], 5)])
    assert (alone["total"], alone["apart"], alone["parts"]) == (0, 5, [])


@pytest.mark.parametrize(("largest", "top"), [(0, 1), (1, 1), (3, 4), (5, 10), (11, 20), (99, 100)])
def test_top_of_the_axis(largest, top):
    assert charts.scale_of(largest) == top


def test_columns():
    chart = charts.columns([("", "one", 1, ""), ("", "none", 0, ""), ("", "big", 400, "")], "x")
    heights = [column["height"] for column in chart["columns"]]
    assert heights == [2, 0, charts.HEIGHT] and chart["total"] == 401
    assert [tick["value"] for tick in chart["ticks"]] == [0, 200, 400]
    assert charts.columns([], "x")["total"] == 0


JANUARY, JULY = dt.date(2026, 1, 1), dt.date(2026, 7, 1)


def test_support_before_and_after_its_end():
    period = Period(JANUARY, JULY)
    before, after = charts.support(period, dt.date(2026, 4, 1), "tool 1")
    assert (before.tone, after.tone) == ("supported", "ended")
    assert number(before.x) == 0 and number(before.width) == pytest.approx(number(after.x))
    assert [span.tone for span in charts.support(period, dt.date(2025, 1, 1), "x")] == ["ended"]
    [span] = charts.support(period, dt.date(2027, 1, 1), "x")
    assert (span.tone, number(span.width)) == ("supported", 100)
    [before, _] = charts.support(period, dt.date(2026, 4, 1), "x", since=dt.date(2026, 3, 1))
    assert before.start == dt.date(2026, 3, 1)  # nothing before its release
    # The last day is still visible.
    assert number(charts.support(period, JULY, "x")[0].width) == 100


def test_spans_stay_in_the_period():
    period = Period(JANUARY, JULY)
    rows = [
        Span(dt.date(2024, 1, 1), dt.date(2025, 1, 1), "x", "before"),
        Span(dt.date(2025, 1, 1), dt.date(2030, 1, 1), "x", "all", "1.0"),
        Span(JULY, JULY, "x", "last day", "2.0"),
    ]
    everything, last = charts.spans(period, rows)
    assert (everything.title, everything.x, everything.width) == ("all", "0.000%", "100.000%")
    assert everything.text == "1.0" and last.text == ""  # no room for it
    assert number(last.x) + number(last.width) <= 100
    assert len(period.months(3)) <= 3 and period.months()[0]["label"] == "Feb 2026"


@pytest.mark.parametrize(
    ("version", "latest", "expected"),
    [
        ("8.4.21", "8.4.21", True),
        ("8.4.21-22", "8.4.21", True),  # a revision of the publisher
        ("v1.2.3", "1.2.3", True),
        ("8.4.9", "8.4.21", False),
        ("8.4", "8.4.21", None),  # it does not say which one
        ("8.4.22", "8.4.21", None),  # the published data is older
        ("1.2.3-rc1", "1.2.3", None),
        ("3.0.4", "3.0", None),  # another version, more recent than the data
        ("9.0.0-canary.3", "9.0.0", None),
        ("26-ea+5", "26", None),
        ("26+35", "26", True),
        ("4.0.0.CR1", "4.0.0", None),
        ("1.2-0.1.rc1", "1.2", None),
        ("latest", "1.2.3", None),
        ("1.2.3", "", None),
        ("", "1.2.3", None),
        ("1.2a", "1.2.3", None),
    ],
)
def test_last_version_of_its_cycle(version, latest, expected):
    assert is_last(version, latest) is expected


# Pins

TOP = "\x1e/etc/apt/preferences\n"
FILE = "\x1e/etc/apt/preferences.d/tool.pref\n"


def test_reading_the_pins():
    text = (
        TOP
        + "Explanation: why\nPackage: *\nPin: release o=example\nPin-Priority: -1\n\n"
        + FILE
        + "# comment\nPackage: tool\n lib-tool\nPin: version 1.2.*\nPin-Priority: 1001\n\n\n"
        + "package: other\npin: origin example.com\n\n# only a comment\n"
        + "\x1e/etc/apt/preferences.d/tool.pref.bak\nnot read by APT\n"
    )
    found = [(pin.package, pin.pin, pin.priority, pin.file) for pin in parse(text)]
    assert found == [
        ("*", "release o=example", -1, "preferences"),
        ("tool lib-tool", "version 1.2.*", 1001, "tool.pref"),
        ("other", "origin example.com", None, "tool.pref"),
    ]
    assert [
        pin.package
        for pin in parse(
            FILE + "Package: a\r\nPin: version 1\r\n\r\nPackage: b\r\nPin: version 1\r\n"
        )
    ] == ["a", "b"]
    assert parse("") == [] and parse(TOP + "\n") == []


@pytest.mark.parametrize(
    "text",
    [
        "Package: tool\n",
        FILE + "<html>\n",
        FILE + "Package: tool\nPin-Priority: 5\n",
        FILE + "Package: tool\nPin: version 1\nPin-Priority: high\n",
        FILE + "Package: to\x07ol\nPin: version 1\n",
        FILE + f"Package: {'a' * 501}\nPin: version 1\n",
        "\x1e/etc/passwd\nPackage: tool\nPin: version 1\n",
        FILE + "Package: a\nPin: version 1\nPackage: b\nPin: version 2\n",
        FILE + "Package: a\nPin: version 1\n\n" * (MAX_PINS + 1),
    ],
)
def test_what_is_not_understood_is_never_a_pin(text):
    with pytest.raises(ValueError):
        parse(text)


@pytest.mark.parametrize(
    ("package", "name", "source", "expected"),
    [
        ("tool", "tool", "", True),
        ("tool", "tool2", "", False),
        ("a tool*", "tool2", "", True),
        ("tool:amd64", "tool", "", True),
        ("src:tool", "lib", "tool", True),
        ("src:tool", "tool", "", False),
        ("/^tool/", "tool", "", None),
        ("/^x/ tool", "tool", "", True),
    ],
)
def test_the_package_of_a_pin(package, name, source, expected):
    assert applies_to(package, name, source) is expected


@pytest.mark.parametrize(
    ("pin", "version", "expected"),
    [
        ("version 1.2.*", "1.2.3-1", True),
        ("version 1.2.*", "5:1.2.3-1", False),  # as APT: the epoch is needed
        ("Version\t5:1.2.*", "5:1.2.3-1", True),
        ("version 5:1.2.*", "5:1.2.3-1", True),
        ("version 1.2.*", "1.3.0-1", False),
        ("release o=example", "1.2.3", None),
        ("version ", "1.2.3", None),
        ("version /1.2/", "1.2.3", None),
    ],
)
def test_does_the_version_follow_the_pin(pin, version, expected):
    assert follows(pin, version) is expected


@pytest.mark.parametrize(
    ("package", "pin", "priority", "expected"),
    [
        ("tool", "version 1.*", 1001, "followed"),
        ("tool", "version 2.*", 1001, "different"),
        ("tool", "version 1.*", -1, "forbidden"),
        ("tool", "version 2.*", -1, "followed"),
        ("tool", "release o=example", -1, "other"),
        ("/tool/", "version 1.*", 1001, "expression"),  # it can be about it: not "no pin"
        ("other", "version 1.*", 1001, ""),
    ],
)
def test_what_a_pin_says(package, pin, priority, expected):
    assert answer(Pin(package, pin, priority, "x"), "tool", "", "1.2") == expected


@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        # One month in two, and January is never one of them.
        ("2027-01-01", "2029-01-01", ["Feb 2027", "Apr", "Jun", "Aug", "Oct", "Dec"]),
        ("2027-01-01", "2028-01-01", ["Feb 2027", "Mar", "Apr", "May", "Jun", "Jul"]),
        ("2026-11-15", "2027-05-15", ["Dec 2026", "Jan 2027", "Feb", "Mar", "Apr", "May"]),
        # More than two years: under every month.
        ("2026-01-01", "2029-01-01", ["Feb 2026", "Aug 2026", "Feb 2027", "Aug 2027", "Feb 2028"]),
    ],
)
def test_the_year_is_under_the_months(start, end, expected):
    months = Period(dt.date.fromisoformat(start), dt.date.fromisoformat(end)).months()
    shown = [f"{month['month']} {month['year']}".strip() for month in months]
    assert shown[: len(expected)] == expected
    years = [text.split()[1] for text in shown if " " in text]
    assert len(years) == (len(months) if "2028" in expected[-1] else len(set(years)))
    if (start, end) == ("2027-01-01", "2029-01-01"):
        assert years == ["2027", "2028"]
