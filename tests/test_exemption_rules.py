from types import SimpleNamespace

import pytest

from exemptions.rules import NVD, Target, may_still_be, question, refusal, target_of

DEBIAN = "debian:trixie"


def row(**fields):
    values = {
        "component_id": 1,
        "origin": "package",
        "name": "tool",
        "version": "1.2.0",
        "full_version": "1.2.0-3",
        "source_package": "tool-src",
        "source_version": "1.2.0-3",
        "provider": "distribution",
        "repository": "",
    }
    return SimpleNamespace(**values | fields)


PACKAGE = Target(1, DEBIAN, "tool-src", "package", "1.2.0-3")
OTHER = Target(1, NVD, "", "package", "1.2.0-3")


@pytest.mark.parametrize(
    ("release", "fields", "expected"),
    [
        (DEBIAN, {}, PACKAGE),
        ("debian:forky", {}, Target(1, "debian:forky", "tool-src", "package", "1.2.0-3")),
        (DEBIAN, {"provider": "other"}, OTHER),
        ("", {"provider": "other"}, OTHER),
        (DEBIAN, {"origin": "docker", "provider": ""}, Target(1, NVD, "", "docker", "1.2.0-3")),
        ("", {}, None),  # the release is not known: nothing is compared
        ("ubuntu:24.04", {}, None),
    ],
)
def test_a_mark_is_linked_to_the_version_and_to_the_source(release, fields, expected):
    assert target_of(release, row(**fields)) == expected


@pytest.mark.parametrize(
    ("target", "release", "fields", "expected"),
    [
        (PACKAGE, DEBIAN, {}, True),
        (PACKAGE, DEBIAN, {"full_version": "1.2.0-4"}, False),
        (PACKAGE, DEBIAN, {"component_id": 2}, False),
        (PACKAGE, "debian:forky", {}, False),
        (PACKAGE, DEBIAN, {"provider": "other"}, False),
        (OTHER, DEBIAN, {"provider": "other"}, True),
        (OTHER, DEBIAN, {}, False),
        # What could not be determined is not a change.
        (PACKAGE, "", {}, True),
        (PACKAGE, DEBIAN, {"provider": ""}, True),
        (PACKAGE, "debian:forky", {"provider": ""}, False),
    ],
)
def test_a_mark_only_ends_when_the_version_is_certainly_gone(target, release, fields, expected):
    assert may_still_be(target, release, row(**fields)) == expected


@pytest.mark.parametrize(
    ("before", "now", "was_exploited", "is_exploited", "expected"),
    [
        (["review", "x"], ["review", "x"], False, False, ""),
        (["review", "x"], ["affected", ""], False, False, "result changed"),
        (["review", "x"], ["review", "y"], False, False, "result changed"),
        (["open", "", ""], ["fixed", "1.2.0-4", ""], False, False, "result changed"),
        (["open", "", "unimportant"], ["open", "", ""], False, False, "result changed"),
        (["review", "x"], ["review", "x"], False, True, "exploited"),
        (["review", "x"], ["review", "x"], None, True, "exploited"),
        (["review", "x"], ["review", "x"], True, True, ""),  # known at the decision
        (["review", "x"], ["review", "x"], False, None, ""),
        (["review", "x"], None, False, False, ""),  # no longer a CVE of this version
        (["review", "x"], None, False, True, ""),
    ],
)
def test_what_questions_a_mark(before, now, was_exploited, is_exploited, expected):
    found = question(before, now, was_exploited, is_exploited, False, False)
    assert expected in found and bool(found) == bool(expected)


@pytest.mark.parametrize(
    ("was_urgent", "is_urgent", "expected"),
    [(False, True, "P1"), (True, True, ""), (True, False, ""), (False, False, "")],
)
def test_only_a_cve_that_becomes_p1_questions_a_mark(was_urgent, is_urgent, expected):
    state = ["affected", ""]
    found = question(state, state, False, False, was_urgent, is_urgent)
    assert expected in found and bool(found) == bool(expected)
    assert question(state, None, False, False, was_urgent, is_urgent) == ""  # not found now
    # Known to be exploited at the decision: the person knew what matters most.
    assert question(state, state, True, True, was_urgent, is_urgent) == ""
    assert question(state, state, True, None, was_urgent, is_urgent) == ""


@pytest.mark.parametrize(
    ("number", "exploited", "expected"),
    [
        (0, 0, "Select at least one"),
        (1, 0, ""),
        (50, 0, ""),
        (51, 0, "at most 50"),
        (1, 1, ""),
        (2, 1, "alone"),
    ],
)
def test_selection(number, exploited, expected):
    cves = [f"CVE-2026-{1000 + index}" for index in range(number)]
    found = refusal(cves, set(cves[:exploited]))
    assert expected in found and bool(found) == bool(expected)
