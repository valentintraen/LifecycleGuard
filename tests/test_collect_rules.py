import pytest

from catalog.detection import Found, State, absent, present, unknown
from collect.rules import Outcome, changes, outcome, without_ignored

OLD = Found("nginx", "1.22", "1.22-1")
NEW = Found("nginx", "1.24", "1.24-1")
PACKAGE_OLD, PACKAGE_NEW = ("package", "1.22-1"), ("package", "1.24-1")


def test_outcome():
    assert outcome([("package", absent()), ("command", absent())]) == Outcome()
    assert outcome([("package", present(OLD)), ("http", absent())]).found == (("package", OLD),)
    partial = outcome([("package", present(OLD)), ("docker", unknown("Denied."))])
    assert partial == Outcome((("package", OLD),), "Denied.")
    assert outcome([("docker", unknown("Denied.")), ("docker", unknown("Denied."))]).reason == (
        "Denied."
    )
    assert outcome([]).reason  # nothing was searched: nothing is known


def test_changes():
    update = changes({PACKAGE_OLD}, Outcome((("package", NEW),)))
    assert (update.opened, update.closed) == ({PACKAGE_NEW: NEW}, {PACKAGE_OLD})
    same = changes({PACKAGE_OLD}, Outcome((("package", OLD),)))
    assert (same.seen, same.opened, same.closed) == ({PACKAGE_OLD: OLD}, {}, set())
    assert changes({PACKAGE_OLD}, Outcome()).closed == {PACKAGE_OLD}


def test_an_unknown_detector_closes_nothing():
    assert not changes({PACKAGE_OLD}, Outcome(reason="Denied.")).closed
    # Another detector is unknown: this one answered, and found another version.
    results = [("package", present(NEW)), ("http", unknown("Refused."))]
    http = ("http", "1")
    assert changes({PACKAGE_OLD, http}, outcome(results)).closed == {PACKAGE_OLD}
    assert not changes({PACKAGE_OLD}, outcome([("package", absent()), results[1]])).closed
    both = [*results, ("package", unknown("Denied."))]
    assert not changes({PACKAGE_OLD}, outcome(both)).closed
    partial = changes({PACKAGE_OLD}, Outcome((("package", NEW),), "Denied."))
    assert partial.opened and not partial.closed


def test_several_versions_and_several_origins():
    found = (("package", OLD), ("package", NEW), ("docker", OLD), ("package", OLD))
    assert len(changes(set(), Outcome(found)).opened) == 3


@pytest.mark.parametrize(
    ("mysql", "mariadb", "expected"),
    [
        (Outcome((("package", OLD),)), Outcome((("package", NEW),)), Outcome(is_hidden=True)),
        (Outcome(reason="x"), Outcome((("package", NEW),), "y"), Outcome(is_hidden=True)),
        (Outcome(), Outcome((("package", NEW),)), Outcome()),
        (Outcome((("package", OLD),)), Outcome(), Outcome((("package", OLD),))),
        (Outcome(reason="x"), Outcome(reason="y"), Outcome(reason="x")),
        (Outcome(), Outcome(reason="y"), Outcome()),
    ],
)
def test_ignored_if_present(mysql, mariadb, expected):
    outcomes = without_ignored({"mysql": mysql, "mariadb": mariadb}, {"mysql": "mariadb"})
    assert outcomes == {"mysql": expected, "mariadb": mariadb}


def test_ignored_if_present_with_an_unknown_component():
    outcomes = {"mysql": Outcome((("package", OLD),)), "mariadb": Outcome(reason="Denied.")}
    kept = without_ignored(outcomes, {"mysql": "mariadb"})["mysql"]
    assert kept.found and kept.is_doubtful and "Denied." in kept.reason


def test_ignored_if_present_with_an_inactive_component():
    mysql = Outcome((("package", OLD),))
    assert without_ignored({"mysql": mysql}, {"mysql": "mariadb"}) == {"mysql": mysql}


@pytest.mark.parametrize(
    "found",
    [
        Found("a", "", ""),
        Found("a", "1", "1" * 256),
        Found("a", "1", "1\x00"),
        Found("a" * 501, "1", "1"),
    ],
)
def test_text_that_cannot_be_stored_is_unknown(found):
    assert present(OLD, found).state == State.UNKNOWN
