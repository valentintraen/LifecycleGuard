"""What is compared, and what is never said to be free of vulnerabilities."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from django.template.loader import render_to_string

from catalog.detection import Found
from catalog.kernel import is_kernel_command, link, running_package
from vulns.rules import Key, findings, key_of, merged, refusal, summary

NOW = datetime(2026, 12, 27, 12, tzinfo=UTC)


def row(**fields):
    values = {
        "origin": "package",
        "name": "libtool1",
        "full_version": "1.0-2+b1",
        "source_package": "tool",
        "source_version": "1.0-2",
        "provider": "distribution",
        "repository": "Debian",
    }
    return SimpleNamespace(**values | fields)


# What can be compared


def test_debian_uses_the_source_package():
    assert key_of("debian:trixie", row()) == (Key("debian:trixie", "tool", "1.0-2"), "")


def test_rpm_uses_the_package_and_its_source():
    own = row(full_version="1:1.0-2.el9", provider="", repository="Red Hat, Inc.")
    assert key_of("rhel:9", own)[0] == Key("rhel:9", "libtool1", "1:1.0-2.el9", "tool")


@pytest.mark.parametrize(
    ("release", "fields"),
    [
        ("", {}),
        ("ubuntu:noble", {}),
        ("linuxmint:zena", {}),
        ("debian:trixie", {"provider": "other", "repository": "Vendor"}),
        ("debian:trixie", {"provider": "", "repository": ""}),
        ("debian:trixie", {"origin": "docker"}),
        ("debian:trixie", {"origin": "http"}),
        ("debian:trixie", {"origin": "command", "source_package": "", "source_version": ""}),
        ("debian:trixie", {"source_version": ""}),  # collected before this version
        ("debian:trixie", {"source_package": ""}),
        ("debian:trixie", {"source_version": "not a version"}),
        ("rhel:9", {"repository": "Fedora Project"}),  # EPEL
        ("rhel:9", {"repository": ""}),
        ("rocky:9", {"repository": "Red Hat, Inc."}),
        ("rhel:9", {"repository": "Red Hat, Inc.", "full_version": "1-1.module+el9"}),
    ],
)
def test_not_checked_with_a_reason(release, fields):
    key, reason = key_of(release, row(**fields))
    assert key is None and reason


# Comparison

ENTRIES = [
    ["CVE-2026-0001", "fixed", "1.0-2", False],
    ["CVE-2026-0002", "fixed", "1.0-3", False],
    ["CVE-2026-0003", "open", "", False],
    ["CVE-2026-0004", "undetermined", "", False],
]


def test_backported_fix():
    """The same upstream version, before and after the fix of the distribution."""
    before = findings(Key("debian:trixie", "tool", "1.0-1"), ENTRIES)
    after = findings(Key("debian:trixie", "tool", "1.0-2"), ENTRIES)
    assert before.keys() - after.keys() == {"CVE-2026-0001"}
    assert after["CVE-2026-0002"] == ("fixed", "1.0-3", False)
    assert after.keys() == {"CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"}


def test_source_package_completes_the_package():
    own = [["CVE-2026-0001", "fixed", "1.0-3.el9", False]]
    source = [["CVE-2026-0001", "fixed", "1.0-2.el9", False]]
    source += [["CVE-2026-0002", "fixed", "1.0-4.el9", False]]
    assert sorted(merged(own, source)) == [source[0], *own, source[1]]
    assert merged(own, own) == own
    assert merged(own, None) is None and merged(None, source) is None


# Red Hat: a CVE is often fixed by one update for each minor release

UPDATES = ["1.0-23.el9_2.4", "1.0-26.el9_3.2"]


@pytest.mark.parametrize(
    ("version", "updates", "expected"),
    [
        ("1.0-20.el9", UPDATES, UPDATES[0]),
        ("1.0-23.el9_2.3", UPDATES, UPDATES[0]),
        ("1.0-23.el9_2.4", UPDATES, None),
        ("1.0-23.el9_2.5", UPDATES, None),
        ("1.0-26.el9_3", UPDATES, UPDATES[1]),  # higher than the first update, and not fixed
        ("1.0-26.el9_3.1", UPDATES, UPDATES[1]),
        ("1.0-26.el9_3.2", UPDATES, None),
        ("1.0-29.el9_4", UPDATES, None),
        ("1.0-25.el9", UPDATES, UPDATES[1]),  # unknown minor release
        ("1.0-29.el9_4", [*UPDATES, "1.0-31.el9_5"], "1.0-31.el9_5"),
        # A fix completed later in the same minor release.
        ("1.0-23.el9_2.4", [*UPDATES, "1.0-23.el9_2.6"], "1.0-23.el9_2.6"),
    ],
)
def test_update_of_another_minor_release(version, updates, expected):
    entries = [["CVE-2026-0001", "fixed", fixed, False] for fixed in reversed(updates)]
    found = findings(Key("rhel:9", "tool", version), entries)
    assert found == ({"CVE-2026-0001": ("fixed", expected, False)} if expected else {})


# Size of a database


@pytest.mark.parametrize(
    ("former", "new", "is_refused"),
    [
        ({}, {"a": 100}, False),
        ({}, {"a": 99}, True),
        ({"a": 1000}, {"a": 500}, False),
        ({"a": 1000}, {"a": 499}, True),
        ({"a": 1000, "b": 1000}, {"a": 1900, "b": 499}, True),
        ({"a": 1000, "b": 100}, {"a": 1000}, False),  # the end of a release
        ({"a": 1000, "b": 1100}, {"a": 1000}, True),
        ({"a": 1000}, {"a": 5000}, False),
    ],
)
def test_much_smaller_database_is_refused(former, new, is_refused):
    assert bool(refusal(former, new, 100)) == is_refused


# Display


def shown(counts, days=0, system="debian"):
    return summary(counts, system=system, dated_at=NOW - timedelta(days=days), now=NOW)


def test_minor_vulnerabilities_are_counted_apart():
    found = shown({("fixed", False): 2, ("open", False): 842, ("open", True): 58})
    assert (found.fixed, found.unfixed, found.minor, found.total) == (2, 842, 58, 902)


def test_absence_expires_after_thirty_days():
    assert shown({}, days=30).is_checked
    assert not shown({}, days=30).total
    old = shown({}, days=31)
    assert not old.is_checked and "30 days" in old.reason
    # What is known remains displayed.
    known = shown({("fixed", False): 1}, days=31)
    assert known.is_checked and known.is_old and known.fixed == 1


def test_warning_after_seven_days():
    assert not shown({}, days=7).is_old and shown({}, days=8).is_old


def test_source_without_open_vulnerabilities_says_so():
    assert shown({}, system="rocky").only_fixed and not shown({}).only_fixed


@pytest.mark.parametrize(
    ("system", "text"),
    [
        ("debian", "No known CVE"),
        ("rhel", "No missing security update"),
        ("almalinux", "No missing security update"),
        ("rocky", "None found, in incomplete data"),
    ],
)
def test_text_when_nothing_is_found(system, text):
    page = render_to_string("vulns/summary.html", {"cves": shown({}, system=system)})
    assert text in page
    assert ("No known CVE" in page) == (system == "debian")


# Running kernel


def collected(item):
    """What a collection saves."""
    fields = {"source_package": item.source, "origin": "command"}
    return SimpleNamespace(**vars(item) | fields)


UNAME = "6.12.10+deb13-amd64\n#1 SMP PREEMPT_DYNAMIC Debian 6.12.10-1 (2026-01-02)\n"


def image(name="linux-image-6.12.10+deb13-amd64", **fields):
    values = {
        "version": "6.12.10",
        "full_version": "6.12.10-1",
        "source": "linux-signed-amd64",
        "source_version": "6.12.10+1",
        "provider": "distribution",
        "repository": "Debian",
    }
    return Found(name, **values | fields)


def test_kernel_is_linked_to_its_package():
    package = running_package(UNAME, [image(), Found("bash", "5", "5-1", "bash")], "dpkg")
    assert (package.source, package.source_version) == ("linux", "6.12.10-1")
    item = link(Found("uname -v", "6.12.10-1", "6.12.10-1"), package)
    key, _ = key_of("debian:trixie", collected(item))
    assert key == Key("debian:trixie", "linux", "6.12.10-1")


@pytest.mark.parametrize(
    ("text", "packages"),
    [
        (UNAME, []),  # removed, or in a container
        (UNAME, [image("linux-image-6.12.20+deb13-amd64")]),  # updated, not restarted
        (UNAME, [image(full_version="6.12.10-2")]),  # same name, other version
        (UNAME, [image(provider="")]),
        (UNAME, [image(provider="other")]),
        (UNAME, [image(source="custom")]),
        (UNAME, [image(), image("linux-image-6.12.10+deb13-amd64-unsigned")]),
        (UNAME.replace("Debian ", ""), [image()]),
        ("6.12.10+deb13-amd64\n", [image()]),
        ("", [image()]),
    ],
)
def test_uncertain_kernel_is_not_linked(text, packages):
    package = running_package(text, packages, "dpkg")
    assert package is None
    item = Found("uname -v", "6.12.10-1", "6.12.10-1")
    assert link(item, package) == item
    key, reason = key_of("debian:trixie", collected(item))
    assert key is None and "certainty" in reason


def test_red_hat_kernel():
    text = "5.14.0-600.1.1.el9_8.x86_64\n#1 SMP PREEMPT_DYNAMIC\n"
    packages = [
        Found("kernel-core", "5.14.0", f"5.14.0-{release}", "kernel", repository="Red Hat, Inc.")
        for release in ("600.1.1.el9_8", "601.1.1.el9_8")
    ]
    package = running_package(text, packages, "rpm")
    item = link(Found("uname -r", "5.14.0-600", "5.14.0-600"), package)
    key, _ = key_of("rhel:9", collected(item))
    assert key == Key("rhel:9", "kernel-core", "5.14.0-600.1.1.el9_8", "kernel")
    realtime = text.replace("x86_64", "x86_64+rt")
    assert running_package(realtime, packages[1:], "rpm") is None


def test_kernel_command():
    assert is_kernel_command("uname -v; uname -r") and not is_kernel_command("unameit")
