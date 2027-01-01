"""Comparison of an installed version with what a CVE describes. Every text is fictional."""

import time
import unicodedata
from itertools import combinations, permutations, product

import pytest

from matching.rules import (
    is_other_name,
    is_paid_edition,
    is_same_product,
    is_vendor_only,
    looks_related,
    paid_edition_of,
    slug,
    without_edition,
)
from matching.verdict import (
    AFFECTED,
    AUTHOR,
    NOT_AFFECTED,
    OTHER_PRODUCT,
    REVIEW,
    assess,
    author_names,
    described_by_nvd,
    details,
    is_vague,
    lasting_reason,
    looks_alike,
    names_of,
    packages_of,
)
from matching.versions import (
    ELSEWHERE,
    LIKELY_NO,
    NO,
    OVERLAP,
    PARTIAL,
    UNCLEAR,
    UNSAID,
    YES,
    Range,
    any_of,
    parse,
    read_list,
    read_sentence,
    read_text,
)

TOOL = ("example", "tool")


def cpe(product="tool", version="*", update="*", part="a", vendor="example", target="*", **bounds):
    criteria = f"cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:*:*:*:{target}:*:*"
    return {"vulnerable": True, "criteria": criteria} | bounds


def node(*matches, operator="OR", **fields):
    return {"operator": operator, "matches": list(matches)} | fields


def content(*configurations, affected=()):
    configurations = [
        item if isinstance(item, dict) else {"nodes": [node(*item)]} for item in configurations
    ]
    return {
        "configurations": configurations,
        "affected": list(affected),
        "scores": [],
        "exploited": "",
    }


def item(*versions, vendor="Example", product="Tool", **fields):
    rows = [
        {"version": row, "status": "affected"} if isinstance(row, str) else row for row in versions
    ]
    return {"vendor": vendor, "product": product, "versions": rows} | fields


def kind(data, version, is_partial=False, chosen=TOOL):
    names = {chosen} if isinstance(chosen, tuple) else chosen
    return assess(data, version, names.__contains__, is_partial).kind


@pytest.mark.parametrize(
    ("criteria", "expected", "is_sure"),
    [
        ("cpe:2.3:a:acme:app:1.0", set(), True),  # cut, but it is the name of the author
        ("cpe:2.3:a:acme:my_app:cd:1.0:*:*:*:*:*:*:*", {("acme", "my_app")}, False),
        ("cpe:2.3:a:acme_inc:app:cd:1.0:*:*:*:*:*:*:*", {("acme_inc", "app")}, True),
        ("cpe:2.3:a:acme:ap", {("acme", "ap")}, False),  # perhaps cut in the name
        ("cpe:2.3:acme:app:1.0:*:*:*:*:*:*:*", set(), False),  # the part is missing
        ("cpe:2.3:a:acme", set(), False),
        ("cpe:2.3:", set(), False),
        ("CPE:2.3:a:acme:other:*:*:*:*:*:*:*:*", {("acme", "other")}, True),
    ],
)
def test_names_of_a_malformed_cpe(criteria, expected, is_sure):
    item = {"vendor": "Acme", "product": "App", "cpes": [criteria]}
    found = names_of({"configurations": [], "affected": [item]})
    assert found == ({("acme", "app"), *expected}, is_sure)


@pytest.mark.parametrize(
    "criteria", ["cpe:2.3:a:perl:archive::tar" + ":*" * 8, "cpe:2.3:a:example:tool:1.0"]
)
def test_malformed_cpe_of_the_nvd_is_never_sure(criteria):
    """Nothing says where the product ends."""
    names, is_complete = names_of(content([{"vulnerable": True, "criteria": criteria}]))
    assert names and not is_complete


def test_malformed_cpe_is_not_compared_with_the_versions():
    cut = {"vulnerable": True, "criteria": "cpe:2.3:a:example:tool:1.0"}
    data = [content([cut]), content([cpe(versionEndExcluding="1.4")])]
    assert looks_alike("1.0", data, {TOOL}.__contains__)
    assert looks_alike("1.0", data[:1], {TOOL}.__contains__) is None


@pytest.mark.parametrize(
    ("bounds", "version", "expected"),
    [
        ({"versionEndExcluding": "2.4.10"}, "2.4.9", AFFECTED),
        ({"versionEndExcluding": "2.4.10"}, "2.4.10", NOT_AFFECTED),
        ({"versionEndIncluding": "2.4.10"}, "2.4.10", AFFECTED),
        ({"versionEndIncluding": "2.4.10"}, "2.4.11", NOT_AFFECTED),
        ({"versionStartIncluding": "2.4.0", "versionEndExcluding": "3"}, "2.4.0", AFFECTED),
        ({"versionStartIncluding": "2.4.0", "versionEndExcluding": "3"}, "2.3.9", NOT_AFFECTED),
        ({"versionStartExcluding": "2.4.0", "versionEndExcluding": "3"}, "2.4.0", NOT_AFFECTED),
        ({"versionStartExcluding": "2.4.0", "versionEndExcluding": "3"}, "2.4.1", AFFECTED),
        ({"versionStartIncluding": "2.4.0"}, "9.0.0", AFFECTED),
        ({"versionEndIncluding": "2.4"}, "2.4.3", NOT_AFFECTED),  # a CPE is precise
        ({"versionEndExcluding": "not a version"}, "2.4.3", REVIEW),
        ({}, "2.4.3", AFFECTED),  # every version
    ],
)
def test_bounds_of_the_nvd(bounds, version, expected):
    assert kind(content([cpe(**bounds)]), version) == expected


@pytest.mark.parametrize(
    ("version", "update", "installed", "expected"),
    [
        ("1.2.3", "*", "1.2.3", AFFECTED),
        ("1.2.3", "*", "1.2.4", NOT_AFFECTED),
        ("1.2.3", "rc1", "1.2.3", NOT_AFFECTED),
        ("1.2.3", "rc1", "1.2.3-rc1", AFFECTED),
        ("-", "*", "1.2.3", REVIEW),  # no version is known
    ],
)
def test_single_version_of_the_nvd(version, update, installed, expected):
    assert kind(content([cpe(version=version, update=update)]), installed) == expected


@pytest.mark.parametrize(
    ("bounds", "version", "expected"),
    [
        # The tag 8.4 is some 8.4.x: a part of the range is never "not affected".
        ({"versionEndExcluding": "8.4.5"}, "8.4", REVIEW),
        ({"versionStartIncluding": "8.4.2"}, "8.4", REVIEW),
        ({"versionStartIncluding": "8.4.2", "versionEndExcluding": "8.4.5"}, "8.4", REVIEW),
        ({"versionEndIncluding": "8.4"}, "8.4", REVIEW),
        ({"versionEndIncluding": "8.4.0"}, "8.4", REVIEW),
        ({"versionStartExcluding": "8.4.0"}, "8.4", REVIEW),
        ({"versionEndExcluding": "8.5"}, "8.4", AFFECTED),
        ({"versionEndExcluding": "8.4"}, "8.4", NOT_AFFECTED),
        ({"versionEndExcluding": "8.4.0"}, "8.4", NOT_AFFECTED),
        ({"versionStartIncluding": "8.4.0"}, "8.4", AFFECTED),
        ({"versionEndExcluding": "3.3.1"}, "3", REVIEW),
        ({"versionStartIncluding": "8.5"}, "8.4", NOT_AFFECTED),
    ],
)
def test_incomplete_version_of_an_image(bounds, version, expected):
    assert kind(content([cpe(**bounds)]), version, is_partial=True) == expected


def test_incomplete_version_and_single_versions():
    assert kind(content([cpe(version="8.4.3")]), "8.4", is_partial=True) == REVIEW
    assert kind(content([cpe(version="8.4")]), "8.4", is_partial=True) == REVIEW
    assert kind(content([cpe(version="8.3.3")]), "8.4", is_partial=True) == NOT_AFFECTED
    # A complete version with two numbers.
    assert kind(content([cpe(versionEndIncluding="16.4")]), "16.4") == AFFECTED


def test_incomplete_version_is_never_hidden_by_the_other_source():
    range_ = cpe(versionEndExcluding="8.4.5")
    data = content([range_], affected=[item("< 8.4")])
    assert kind(data, "8.4", is_partial=True) == REVIEW
    data = content([cpe(versionEndExcluding="8.4")], affected=[item("< 8.4.5")])
    assert kind(data, "8.4", is_partial=True) == REVIEW


@pytest.mark.parametrize(
    ("own", "text", "expected"),
    [
        # A build of a vendor: 8.4.21-22 is 8.4.21.
        ("8.4.21-22", "<= 8.4.21", YES),
        ("8.4.21-22", "< 8.4.21", NO),
        ("8.4.21-22", "< 8.4.21-22", NO),
        ("8.4.21-22", "< 8.4.21-23", YES),
        ("8.4.21-22", "8.4.0-8.4.9", NO),
        ("8.4.9-7", "8.4.0-8.4.9", YES),
        ("8.4.21-22", "8.4.21-22", YES),
        ("8.4.21", "< 8.4.21-22", UNCLEAR),
        ("1.27.0", "< 1.27.0-0", NO),
        ("1.2.0-rc1", "< 1.2.0", YES),
        ("1.2.0", "< 1.2.0-rc1", NO),
        ("1.2.0-beta2", "< 1.2.0-rc1", YES),
        ("1.1.1k", "< 1.1.1l", YES),
        ("1.1.1k", "<= 1.1.1", NO),
        ("1.2.0-custom", "< 1.2.0", UNCLEAR),
        ("1.2.0-custom", "< 1.3.0", YES),
        ("1.2.3+build5", "<= 1.2.3", YES),
        ("3.0.8", ">= 2.0.0, < 3.0.9", YES),
        ("3.0.9", ">= 2.0.0, < 3.0.9", NO),
        ("3.0.8", ">= 2.0.0 < 3.0.9", YES),
        ("2.0.0", "> 2.0.0", NO),
        ("2.0.0", "= 2.0.0", YES),
        ("2.4.3", "<= 2.4", UNCLEAR),  # is it the whole branch?
        ("2.4.3", "2.4", UNCLEAR),
        ("2.4.3", "2.4.x", YES),
        ("2.5.0", "2.4.x", NO),
        ("2.4", "2.4.x", YES),
        ("2", "2.4.x", PARTIAL),
        ("2.4.3", "*", YES),
        ("8.0.33", "8.0.34 and prior", YES),
        ("8.0.34", " 8.0.34 and earlier ", YES),
        ("8.0.34-26", "8.0.34 and prior", YES),
        ("8.0.35", "8.0.34 and prior", NO),
        ("8.0.5", "8.0 and prior", UNCLEAR),  # is it the whole branch?
    ],
)
def test_text_of_an_author(own, text, expected):
    assert read_text(text).contains(parse(own)) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "n/a",
        "all versions before 2.0",
        "2.0 and prior versions",
        "2.0 and below",
        "2.0 or earlier",
        "2.0 (and earlier)",
        "version 2.0 and prior",
        "Tool 2.0 and earlier",
        "1.0 and prior, 2.0 and prior",
        "1.0 and prior 2.0 and prior",
        "1.0 and 2.0 and prior",
        "1.0-2.0 and prior",
        "2.0.x and prior",
        "2 and prior",
        "< 2.0 and prior",
        "2.0 and prior and later",
        "< 2.0 || > 3.0",
        "< 2.0, < 3.0",
        "< 2.0, = 3.0",
        "8.4.0-8.5",
        "<",
        "< next",
        "4f1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c",
        "1" * 400,
        "<script>",
        "1.2.3; rm -rf /",
    ],
)
def test_unknown_text_is_never_guessed(text):
    assert read_text(text) is None
    assert kind(content(affected=[item(text)]), "2.5.0") == REVIEW


@pytest.mark.parametrize(
    ("text", "version", "expected"),
    [
        ("v1.2.0-v1.2.9", "1.2.5", AUTHOR),
        ("V1.2.0 - V1.2.9", "1.2.9", AUTHOR),
        ("v1.2.0-1.2.9", "1.2.0", AUTHOR),
        ("1.2.0-v1.2.9", "1.2.5", AUTHOR),
        ("v1.2.0-v1.2.9", "1.2.10", REVIEW),
        ("v1.2.0-v1.2.9", "1.1.0", REVIEW),  # older than the versions that are named
        # It is a range, but its form is not certain: never "not affected".
        ("v1.2.0~v1.2.9", "1.2.5", REVIEW),
        ("v1.2.0_v1.2.9", "1.2.5", REVIEW),
        ("v1.2.0..v1.2.9", "1.2.5", REVIEW),
        ("1.2.0\u20131.2.9", "1.2.5", AUTHOR),
        ("= v1.2.0~v1.2.9", "1.2.5", REVIEW),
        ("v1.2.6.2-v3.7.10", "2.0.0", REVIEW),
        ("1.2-1.2.9", "1.2.5", REVIEW),
        ("1.2.0-1.9", "1.5.0", REVIEW),
        ("0-1.9.0", "1.5.0", REVIEW),
        ("0-v1.9.0", "1.5.0", REVIEW),
        ("1.2.0-rc1-1.2.9", "1.2.5", REVIEW),
        ("8.0.36-28.1", "8.0.37", REVIEW),  # one version and its build, or a range?
        # These are one version.
        ("1.2.0-beta.2", "1.3.0", REVIEW),
        ("3.0-7", "4.0", REVIEW),
    ],
)
def test_range_written_as_one_text(text, version, expected):
    assert kind(content(affected=[item(text)]), version) == expected


SERVER, CLIENT = ("example", "tool_server"), ("example", "tool_client")


@pytest.mark.parametrize(
    ("nvd", "author", "expected"),
    [
        # The NVD says "no" about the same product, with its own way to write the name.
        ([cpe(versionEndExcluding="1.4.1")], {}, NOT_AFFECTED),
        ([cpe("tool_server", versionEndExcluding="1.4.1")], {}, NOT_AFFECTED),
        ([cpe(versionEndExcluding="1.4.1")], {"product": "Example Tool Server"}, NOT_AFFECTED),
        # It says "yes", or nothing clear.
        ([cpe(versionEndExcluding="1.6")], {}, REVIEW),
        ([cpe(versionEndExcluding="next")], {}, REVIEW),
        # It did not analyze the CVE.
        ([], {}, REVIEW),
        # Its "no" is about another product, that is chosen too.
        ([cpe("tool_client", versionEndExcluding="1.4.1")], {}, REVIEW),
        ([cpe("tool_client", versionEndExcluding="1.4.1")], {"product": "Tool Server"}, REVIEW),
        # It describes a product that is not chosen.
        ([cpe("other", versionEndExcluding="1.4.1")], {}, REVIEW),
    ],
)
def test_version_that_is_not_listed_needs_the_no_of_the_nvd(nvd, author, expected):
    """The author only names 1.4.0, without a default status. 1.5.0 is installed."""
    data = content(*[[match] for match in nvd], affected=[item("1.4.0", **author)])
    names = {TOOL, SERVER, CLIENT, ("example", "example tool server"), ("example", "tool server")}
    assert kind(data, "1.5.0", chosen=names) == expected


def test_no_of_the_nvd_about_a_product_that_is_not_chosen_does_not_count():
    """It says "no" for the client, that is chosen, and "yes" for the server under another name."""
    nvd = [cpe("tool_client", versionEndExcluding="1.4.1"), cpe(versionEndExcluding="1.6")]
    data = content(*[[match] for match in nvd], affected=[item("1.4.0", vendor="Example Corp")])
    assert kind(data, "1.5.0", chosen={CLIENT, ("example corp", "tool")}) == REVIEW


def test_branch_that_is_not_listed_can_be_confirmed():
    data = content([cpe(versionEndExcluding="1.4.9")], affected=[item("1.4.x")])
    assert kind(data, "1.5.0") == NOT_AFFECTED


def test_no_of_the_nvd_counts_for_each_product_of_the_author():
    nvd = [cpe(versionEndExcluding="1.4.1")]
    both = [item("1.4.0"), item("1.4.0", product="Tool_Client")]
    assert kind(content(nvd, affected=both[:1]), "1.5.0", chosen={TOOL, CLIENT}) == NOT_AFFECTED
    assert kind(content(nvd, affected=both), "1.5.0", chosen={TOOL, CLIENT}) == REVIEW


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (("oracle", "mysql_server"), ("oracle corporation", "mysql server"), True),
        (("mysql", "mysql"), ("oracle corporation", "mysql server"), True),
        (("apache", "http_server"), ("apache software foundation", "apache http server"), True),
        (("nodejs", "node.js"), ("nodejs", "nodejs"), True),
        (("oracle", "mysql_server"), ("oracle", "mysql client"), False),
        (("oracle", "mysql"), ("oracle", "mysql connectors"), False),
        (("acme", "server"), ("acme", "acme"), False),
        (("mysql", "mysql_connector/c++"), ("mysql", "mysql connector/c"), False),
        (("mysql", "mysql_connector/c++"), ("oracle", "mysql connector/c++"), True),
        (("acme", "tool#"), ("acme", "tool"), False),
        (("acme", ""), ("acme", ""), False),
        (("acme", "tool"), ("acme", "tool open source"), True),
        (("acme", "tool"), ("acme", "tool community edition 7.4"), True),
        (("acme", "tool"), ("acme", "tool enterprise"), False),
        (("acme", "tool"), ("acme", "tool plus"), False),
        (("acme", "tool"), ("acme", "tool community server"), True),
        (("acme", "tool"), ("acme", "tool (community edition)"), True),
        (("acme", "tool"), ("acme", "tool community edition 1.9"), True),
        (("acme", "tool"), ("acme", "tool (oss)"), True),
        (("acme", "tool"), ("acme", "tool community version"), True),
        (("acme", "tool"), ("acme", "tool free edition"), True),
        (("acme", "tool"), ("acme", "tool open-source software"), True),
        (("acme", "tool"), ("acme", "tool 7.x"), True),
        (("acme", "tool"), ("acme", "tool ce/ee"), True),
        (("acme", "tool"), ("acme", "tool community & enterprise"), True),
        (("acme", "tool"), ("acme", "tool_open_source_edition"), True),
        (("acme", "tool"), ("acme", "tool server community edition"), True),
        (("acme", "tool"), ("acme", "tool enterprise server"), False),
        (("acme", "tool"), ("acme", "tool enterprise edition (ee)"), False),
        (("acme", "tool"), ("acme", "tool free"), False),
        (("acme", "tool"), ("acme", "tool community plugin"), False),
        (("acme", "tool"), ("acme", "tool community and plugin"), False),
        (("acme", "tool"), ("acme", "tool version"), False),
        (("acme", "tool"), ("acme", "tool 7"), False),
        (("acme", "tool"), ("acme", "tool software"), False),
    ],
)
def test_same_product(first, second, expected):
    assert is_same_product(first, second) is expected
    assert is_same_product(second, first) is expected


RANGES = [
    ("v1.2.0-v1.2.9", "1.2.5"),
    ("0-1.2.9", "1.2.5"),
    ("0.0.0-1.9", "1.2.5"),
    ("1.1.6.2-v1.2.9", "1.2.5"),
    ("v1-v3", "2.0.0"),
    ("v1.2.0-v2", "1.5.0"),
    ("go1.20.0-go1.20.5", "1.20.3"),
    ("8.0.36-28.1-8.0.40", "8.0.38"),
    ("1.2-1.9.9", "1.5.0"),
    ("1.2.0-1.9", "1.5.0"),
    ("1.2.0-1.3.0.4", "1.2.5"),
    # Other prefixes.
    ("V1.2.0-V2", "1.5.0"),
    ("1.2.0-ver2", "1.5.0"),
    ("1.2.0-version1.9", "1.5.0"),
    ("v1.2.0-v.1.9", "1.5.0"),
    ("GO1.20-GO1.22", "1.21.3"),
    ("go1.20-1.22", "1.21.3"),
    # One number, without a prefix.
    ("1-3", "2.0.0"),
    ("v1-3", "2.0.0"),
    ("1.2-9", "1.5.0"),
    ("1.2-9", "8.1.0"),
    ("1.2.0-9", "1.2.5"),
    ("1.2.0-2", "1.5.0"),
    ("8.0.0-5", "8.0.3"),
    ("1.2.0-2", "2.4.0"),
    ("go1-go3", "2.0.0"),
    # The same form as a build.
    ("2.4.0-3.1", "2.8.0"),
    ("1.2.6.2-3.7.10", "2.0.0"),
    ("8.0.36-28.1", "8.0.37"),
]


@pytest.mark.parametrize(("text", "version"), RANGES)
def test_range_in_a_bound_is_not_a_version(text, version):
    affected = item({"status": "affected", "version": "0", "lessThan": text})
    assert kind(content(affected=[affected]), version) == REVIEW


@pytest.mark.parametrize("sign", ["", "= "])
@pytest.mark.parametrize(("text", "version"), RANGES)
def test_range_is_not_a_version_with_a_default_status(sign, text, version):
    affected = item(sign + text, defaultStatus="unaffected")
    assert kind(content(affected=[affected]), version) in (REVIEW, AUTHOR)


# Every dash of Unicode: hyphens, figure, en, em, bar, minus, small, full width…
DASHES = [chr(code) for code in range(0x110000) if unicodedata.category(chr(code)) == "Pd"]
DASHES += ["\u2212", "\u2043", "\u2053", "\u207b", "\u208b", "\u00ad"]


@pytest.mark.parametrize("dash", DASHES)
@pytest.mark.parametrize("default", [{}, {"defaultStatus": "unaffected"}])
def test_every_dash_is_a_simple_dash(dash, default):
    def answers(sign):
        bound = {"status": "affected", "version": "0", "lessThan": f"1.2{sign}1.9.9"}
        rows = [f"1.2.0{sign}1.9.0", f"= v1.2.0 {sign} v1.9.0", f"1.2.0{sign}v2", bound]
        return [
            kind(content(affected=[item(row, **default)]), version)
            for row in rows
            for version in ("1.1.0", "1.5.0", "3.0.0")
        ]

    assert answers(dash) == answers("-")
    assert kind(content(affected=[item(f"1.2.0{dash}1.9.0", **default)]), "1.5.0") == AUTHOR
    assert kind(content([cpe(versionEndExcluding=f"1.2.0{dash}1.9.0")]), "1.5.0") == REVIEW
    # In the build of a limit, and alone, for "no start".
    assert kind(content([cpe(versionEndExcluding=f"8.0.36{dash}28")]), "8.0.35") == AFFECTED
    affected = item(entry(dash, lessThan=f"8.0.36{dash}28"), **default)
    assert kind(content(affected=[affected]), "8.0.35") == AUTHOR


@pytest.mark.parametrize(
    ("text", "version"),
    [("3.1-5.7.1", "4.0.0"), ("1.2.0-1.9", "1.5.0"), ("0-1.9", "1.5.0"), ("0.0.0-1.9", "1.5.0")],
)
def test_range_in_a_bound_of_the_nvd_is_not_a_version(text, version):
    assert kind(content([cpe(versionEndExcluding=text)]), version) == REVIEW


@pytest.mark.parametrize("sign", ["\u2192", "/", "\u2026", ":", "&", ";", "(", "\u00e0", "\u30fc"])
def test_number_is_never_cut_before_an_unknown_sign(sign):
    """1.2.0/1.9.0 is not the version 1.2, followed by ".0/1.9.0"."""
    text = f"1.2.0{sign}1.9.0"
    bound = {"status": "affected", "version": "0", "lessThan": text}
    for row in (text, bound):
        affected = item(row, defaultStatus="unaffected")
        assert kind(content(affected=[affected]), "1.5.0") == REVIEW


def test_build_in_a_bound_is_a_version():
    """The second number is shorter, and starts otherwise: it is a build of 8.0.36."""
    affected = item({"status": "affected", "version": "0", "lessThan": "8.0.36-28.1"})
    assert kind(content(affected=[affected]), "8.0.35") == AUTHOR
    assert kind(content(affected=[affected]), "28.2") == NOT_AFFECTED
    dated = item({"status": "affected", "version": "0", "lessThan": "8.0.36-20240131"})
    assert kind(content(affected=[dated]), "8.0.37") == NOT_AFFECTED
    # The NVD does not write a range in one text.
    assert kind(content([cpe(versionEndExcluding="8.0.36-28.1")]), "8.0.37") == NOT_AFFECTED


@pytest.mark.parametrize("sign", ["= ", "== ", "=", "=="])
@pytest.mark.parametrize("version", ["1.3.0", "1.4.0", "1.4.3", "1.5.0", "3.0.0"])
@pytest.mark.parametrize("default", [{}, {"defaultStatus": "unaffected"}])
@pytest.mark.parametrize(
    "text",
    [
        "1.4.0",
        "v1.4.0",
        "1.4.x",
        "1.4.0-1.4.5",
        "1.4.0 and prior",
        "1.4.0-2",
        "8.0.36-28.1",
        "next",
    ],
)
def test_equal_sign_changes_nothing(sign, version, default, text):
    for nvd in ([], [[cpe(versionEndExcluding="1.4.1")]]):
        data = [content(*nvd, affected=[item(one, **default)]) for one in (text, sign + text)]
        assert kind(data[0], version) == kind(data[1], version)


def entry(version="0", status="affected", **fields):
    return {"version": version, "status": status} | fields


@pytest.mark.parametrize(
    ("affected", "version", "expected"),
    [
        (item(entry(lessThan="1.4")), "1.3.9", AUTHOR),
        (item(entry(lessThan="1.4")), "1.4.0", NOT_AFFECTED),
        (item(entry(lessThanOrEqual="1.4.0")), "1.4.0", AUTHOR),
        (item(entry("1.2", lessThan="1.4")), "1.1.9", NOT_AFFECTED),
        (item(entry("1.2", lessThan="*")), "9.1.9", AUTHOR),
        (item(entry("unspecified", lessThan="1.4")), "1.1.9", AUTHOR),
        (item(entry("1.4.0", lessThanOrEqual="1.4.*")), "1.4.9", AUTHOR),
        (item(entry("1.4.0", lessThanOrEqual="1.4.*")), "1.5.0", NOT_AFFECTED),
        (item(entry("1.4", lessThan="1.*")), "1.9.9", AUTHOR),
        (item(entry("1.4", lessThan="1.*")), "2.0.0", NOT_AFFECTED),
        (item(entry(lessThan="next")), "1.1.9", REVIEW),
        # Fixed in 1.2.9, for the branch 1.2 only.
        (
            item(entry("1.2", lessThan="2", changes=[{"at": "1.2.9", "status": "unaffected"}])),
            "1.2.8",
            AUTHOR,
        ),
        (
            item(entry("1.2", lessThan="2", changes=[{"at": "1.2.9", "status": "unaffected"}])),
            "1.2.9",
            NOT_AFFECTED,
        ),
        (
            item(entry("1.2", lessThan="2", changes=[{"at": "1.2.9", "status": "unaffected"}])),
            "1.2",
            REVIEW,
        ),
        (item(entry("1.2", lessThan="2", changes=[{"at": "x"}])), "1.2.9", REVIEW),
        # What is not listed.
        (item(entry("1.4.0", "unaffected"), defaultStatus="affected"), "1.3.0", AUTHOR),
        (item(entry("1.4.0", "unaffected"), defaultStatus="affected"), "1.4.0", NOT_AFFECTED),
        (item(entry("1.4.0"), defaultStatus="unknown"), "1.3.0", REVIEW),
        (item(entry("1.4.0"), defaultStatus="unaffected"), "1.3.0", NOT_AFFECTED),
        (item(entry("1.4.0", "unaffected")), "1.3.0", REVIEW),
        (item(entry("1.4.0", "unknown")), "1.4.0", REVIEW),
        (item(defaultStatus="affected"), "1.4.0", AUTHOR),
        (item(), "1.4.0", REVIEW),
        # Only the tested versions are named: an older one can be affected too.
        (item("1.4.0"), "1.3.0", REVIEW),
        (item("1.4.0-1.4.5"), "1.3.0", REVIEW),
        # A later one too, as long as the NVD does not say "no".
        (item("1.4.0"), "1.5.0", REVIEW),
        (item("1.4.0-1.4.5"), "1.4.6", REVIEW),
        (item("< 1.3", "1.4.0"), "1.5.0", REVIEW),
        (item("= 1.4.0"), "1.3.0", REVIEW),
        (item("= 1.4.0"), "1.4.0", AUTHOR),
        (item("== 1.4.0"), "1.5.0", REVIEW),
        (item("=1.4.0"), "1.5.0", REVIEW),
        # A branch, or the same start and end, is a list too.
        (item("1.4.x"), "1.3.0", REVIEW),
        (item("1.4.x"), "1.4.7", AUTHOR),
        (item("1.4.x"), "1.5.0", REVIEW),
        (item(entry("1.4.0", lessThanOrEqual="1.4.0")), "1.5.0", REVIEW),
        (item("1.4.0", defaultStatus="unaffected"), "1.5.0", NOT_AFFECTED),
        # Commits say nothing, but do not hide the versions beside them.
        (item(entry("4f1c2d3", versionType="git")), "1.4.0", REVIEW),
        (item(entry("4f1c2d3", versionType="git"), "< 1.3"), "1.4.0", NOT_AFFECTED),
        # Two entries that do not agree.
        (item("< 2.0", entry("1.4.0", "unaffected")), "1.4.0", REVIEW),
        (item("< 2.0", platforms=["Windows"]), "1.4.0", NOT_AFFECTED),
        (item("< 2.0", platforms=["darwin"]), "1.4.0", NOT_AFFECTED),
        (item("< 2.0", platforms=["Windows", "Linux"]), "1.4.0", AUTHOR),
        (item("< 2.0", platforms=["x86"]), "1.4.0", AUTHOR),
    ],
)
def test_data_of_the_author(affected, version, expected):
    assert kind(content(affected=[affected]), version) == expected


def up_to(*ends):
    return item(*[entry("*", lessThanOrEqual=end) for end in ends])


@pytest.mark.parametrize(
    ("ends", "version", "expected"),
    [
        # One limit for each maintained branch: 8.4.21 is fixed, even if it is lower than 9.0.1.
        (("8.0.39", "8.4.2", "9.0.1"), "8.4.21", REVIEW),
        (("8.0.39", "8.4.2", "9.0.1"), "8.4.2", AUTHOR),
        (("8.0.39", "8.4.2", "9.0.1"), "9.0.2", NOT_AFFECTED),  # higher than all of them
        (("8.0.39", "8.4.2", "9.0.1"), "7.5.0", AUTHOR),  # lower than all of them
        (("8.0.39", "8.4.2", "9.0.1"), "8.3.0", REVIEW),  # a branch that is not named
        (("8.0.39", "8.4.2", "9.0.1"), "8.4", REVIEW),
        (("8.0.39", "8.4.2", "9.0.1"), "8", REVIEW),
        (("9.1.0",), "8.4.21", AUTHOR),  # a single limit is read as it is written
    ],
)
def test_one_limit_for_each_branch(ends, version, expected):
    assert kind(content(affected=[up_to(*ends)]), version) == expected


def test_limits_of_the_branches_are_only_trusted_with_the_nvd():
    author = [up_to("8.0.39", "8.4.2", "9.0.1")]
    fixed = cpe(versionStartIncluding="8.4.0", versionEndIncluding="8.4.2")
    assert kind(content([fixed], affected=author), "8.4.21") == NOT_AFFECTED
    assert kind(content([cpe()], affected=author), "8.4.21") == REVIEW


# (start, included), (end, included), then the answer for each installed version.
BRANCH = ("5.1.9", "5.2.0", "5.2", "5.2.7", "5.3.0", "5.4.0", "5.4", "5.4.9", "5.5.0")


@pytest.mark.parametrize("sign", ["x", "X", "*"])
@pytest.mark.parametrize(
    ("start", "end", "expected"),
    [
        # From the first version of the branch.
        ((">=", "5.2."), None, (NO, YES, YES, YES, YES, YES, YES, YES, YES)),
        # After the branch, or after some version of it?
        ((">", "5.2."), None, (NO, UNCLEAR, UNCLEAR, UNCLEAR, YES, YES, YES, YES, YES)),
        # Up to the last version of the branch.
        (None, ("<=", "5.4."), (YES, YES, YES, YES, YES, YES, YES, YES, NO)),
        ((">=", "5.2."), ("<=", "5.4."), (NO, YES, YES, YES, YES, YES, YES, YES, NO)),
        ((">", "5.2."), ("<=", "5.4."), (NO, *[UNCLEAR] * 3, YES, YES, YES, YES, NO)),
    ],
)
def test_bounds_that_are_a_branch(sign, start, end, expected):
    bounds = [f"{bound[0]} {bound[1]}{sign}" for bound in (start, end) if bound]
    found = read_text(", ".join(bounds))
    assert tuple(found.contains(parse(own)) for own in BRANCH) == expected


@pytest.mark.parametrize(("sign", "inside"), [("x", UNCLEAR), ("X", UNCLEAR), ("*", YES)])
def test_excluded_end_that_is_a_branch(sign, inside):
    """ "< 5.*" is the whole branch 5 in the format of the CVEs. "< 5.x" can stop before it."""
    found = read_text(f"< 5.4.{sign}")
    answers = tuple(found.contains(parse(own)) for own in BRANCH)
    assert answers == (YES, YES, YES, YES, YES, inside, inside, inside, NO)
    assert found.fixed == ""


@pytest.mark.parametrize("sign", ["x", "X", "*"])
@pytest.mark.parametrize("end", ["lessThan", "lessThanOrEqual"])
def test_fields_that_start_with_a_branch(sign, end):
    data = content(affected=[item(entry(f"5.2.{sign}", **{end: "5.2.10+security-01"}))])
    assert [kind(data, own) for own in ("5.1.9", "5.2.0", "5.2.9", "5.2.11")] == [
        NOT_AFFECTED,
        AUTHOR,
        AUTHOR,
        NOT_AFFECTED,
    ]
    assert kind(data, "5.2", is_partial=True) == REVIEW


@pytest.mark.parametrize("sign", ["x", "*"])
def test_cpe_bounds_that_are_a_branch(sign):
    start = content([cpe(versionStartIncluding=f"5.2.{sign}", versionEndExcluding="5.2.10")])
    assert kind(start, "5.2.0") == AFFECTED
    assert kind(start, "5.1.9") == NOT_AFFECTED
    after = content([cpe(versionStartExcluding=f"5.2.{sign}", versionEndExcluding="6.0")])
    assert kind(after, "5.2.0") == REVIEW
    assert kind(after, "5.3.0") == AFFECTED
    last = content([cpe(versionEndIncluding=f"5.2.{sign}")])
    assert kind(last, "5.2.9") == AFFECTED
    assert kind(last, "5.3.0") == NOT_AFFECTED


@pytest.mark.parametrize("sign", ["x", "*"])
def test_other_places_of_a_branch(sign):
    # It ends where the branch starts: it means something else.
    assert kind(content(affected=[item(entry(f"5.2.{sign}", lessThan="5.2.0"))]), "5.2.3") == REVIEW
    # Not affected before a branch: the versions of the branch are perhaps affected.
    fixed = item(entry("0", "unaffected", lessThan="5.2.x"), defaultStatus="affected")
    assert kind(content(affected=[fixed]), "5.2.3") == REVIEW
    changes = [{"at": f"5.2.{sign}", "status": "affected"}]
    data = item(entry("4.0", "unaffected", lessThan="6.0", changes=changes))
    assert kind(content(affected=[data]), "5.2.0") == REVIEW


def prior_to(*ends):
    return item(*[entry(f"{end} and prior") for end in ends])


@pytest.mark.parametrize(
    ("ends", "version", "expected"),
    [
        (("8.0.39", "8.4.2", "9.0.1"), "8.4.21", REVIEW),
        (("8.0.39", "8.4.2", "9.0.1"), "8.4.2", AUTHOR),
        (("8.0.39", "8.4.2", "9.0.1"), "9.0.2", REVIEW),
        (("8.0.39", "8.4.2", "9.0.1"), "8.3.0", REVIEW),
        (("8.0.39",), "8.4.21", REVIEW),  # the author alone is not enough
        (("8.0.39",), "8.0.39", AUTHOR),
        (("8.0",), "8.0.39", REVIEW),
    ],
)
def test_and_prior_is_never_a_no_without_the_nvd(ends, version, expected):
    assert kind(content(affected=[prior_to(*ends)]), version) == expected


def test_and_prior_beside_the_nvd():
    old = cpe(versionStartIncluding="8.4.0", versionEndIncluding="8.4.2")
    author = [prior_to("8.0.39", "8.4.2", "9.0.1")]
    assert kind(content([old], affected=author), "8.4.21") == NOT_AFFECTED
    assert kind(content([old], affected=author), "8.4.1") == AFFECTED
    # The limit of the branch says yes, the NVD says no.
    assert kind(content([old], affected=[prior_to("8.4.30")]), "8.4.21") == REVIEW
    # The NVD does not know the end, or depends on another product.
    unknown = cpe(versionEndIncluding="8.4.2_and_earlier")
    assert kind(content([unknown], affected=author), "8.4.21") == REVIEW
    # Another text of the author is not understood.
    doubt = item(entry("8.0.39 and prior"), entry("some builds of 8.4"))
    assert kind(content([old], affected=[doubt]), "8.4.21") == REVIEW


def test_and_prior_that_is_not_affected_is_not_enough_either():
    fixed = item(entry("8.4.30 and prior", status="unaffected"))
    assert kind(content(affected=[fixed]), "8.4.21") == REVIEW


@pytest.mark.parametrize(
    ("platforms", "expected"),
    [
        (["Windows"], NOT_AFFECTED),
        (["Microsoft Windows Server 2012 R2 (Server Core installation)"], NOT_AFFECTED),
        (["Windows 10 Version 1809 for x64-based Systems"], NOT_AFFECTED),
        (["Windows 7 for 32-bit Systems Service Pack 1"], NOT_AFFECTED),
        (["Windows and macOS", "Mac OS X", "android, ios"], NOT_AFFECTED),
        (["darwin/arm64", "FreeBSD"], NOT_AFFECTED),
        (["Windows, Linux"], AUTHOR),
        (["Windows and Linux"], AUTHOR),
        (["FreeBSD/Linux"], AUTHOR),
        (["Windows", "Linux"], AUTHOR),
        (["windows, mac os and etc."], AUTHOR),
        (["Windows Subsystem for Linux"], AUTHOR),
        (["All except Windows"], AUTHOR),
        (["non-Windows"], AUTHOR),
        (["!windows"], AUTHOR),
        (["iOS XE"], AUTHOR),
        (["Windows or any Unix"], AUTHOR),
        (["x64-based Systems"], AUTHOR),
        (["Windows", 3], AUTHOR),
        ([""], AUTHOR),
    ],
)
def test_only_a_text_that_entirely_names_other_systems_excludes_a_cve(platforms, expected):
    assert kind(content(affected=[item("< 2.0", platforms=platforms)]), "1.4.0") == expected


@pytest.mark.parametrize(
    "product", ["azure_linux", "cbl-mariner", "container-optimized_os", "chrome_os"]
)
def test_linux_systems_of_other_vendors_are_a_condition(product):
    for vendor in ("microsoft", "google"):
        assert kind(running_on(cpe(product, "-", part="o", vendor=vendor)), "1.5.0") == REVIEW


@pytest.mark.parametrize(
    ("text", "version"),
    [
        # A range or an open end, that looks like a single version.
        ("2.4.41_and_earlier", "2.4.30"),
        ("2.4.41-and-prior", "2.4.30"),
        ("2.4.0~2.4.41", "2.4.30"),
        ("2.4.0_2.4.41", "2.4.30"),
        ("2.4.0...2.4.41", "2.4.30"),
        ("2.4.0-41", "2.4.30"),
        ("7.0-9", "8.1.0"),
        ("7-9", "8.1.0"),
        ("< 2.4.0~2.4.41", "2.4.30"),
        # The start of a commit, or a date.
        ("1234ab5", "2.4.30"),
        ("20240131", "2.4.30"),
        (">= 20240131", "2.4.30"),
        # A range that contains nothing was not understood.
        (">= 3.0, < 2.0", "2.4.30"),
        ("3.0.1-2.0.1", "2.4.30"),
        ("< 0", "2.4.30"),
    ],
)
def test_misread_text_never_gives_not_affected(text, version):
    assert kind(content(affected=[item(text)]), version) == REVIEW


@pytest.mark.parametrize(
    ("fields", "version"),
    [
        ({"version": "3.0", "lessThan": "2.0"}, "2.4.0"),
        ({"version": "3.0", "lessThan": ""}, "2.4.0"),
        ({"version": "0", "lessThan": "0"}, "2.4.0"),
        ({"version": "0", "lessThanOrEqual": "n/a"}, "2.4.0"),
        ({"version": "2.0", "lessThan": "2.0.0~2.4.1"}, "2.4.0"),
        ({"version": "2.4", "lessThan": "2.4"}, "2.4.3"),
        ({"version": "2.4.0", "lessThan": "2.4.x*"}, "2.4.3"),
        # An open entry, with only the versions where it was fixed.
        ({"version": "2.0.0", "changes": [{"at": "2.9.0", "status": "unaffected"}]}, "2.4.0"),
        # Fixed in 2.0.5 and in 2.4.9: 2.4.0 comes after the first one without the fix.
        (
            {
                "version": "2.0",
                "lessThan": "3",
                "changes": [
                    {"at": "2.0.5", "status": "unaffected"},
                    {"at": "2.4.9", "status": "unaffected"},
                ],
            },
            "2.4.0",
        ),
        # Announced as a commit or a package, but written like a version.
        ({"version": "2.0.0", "lessThan": "2.5.0", "versionType": "rpm"}, "2.4.0"),
    ],
)
def test_misread_fields_never_give_not_affected(fields, version):
    affected = item({"status": "affected"} | fields, "< 1.0", defaultStatus="unaffected")
    assert kind(content(affected=[affected]), version) == REVIEW


def test_versions_announced_as_commits_are_read():
    fields = {"version": "2.0.0", "lessThan": "2.5.0", "versionType": "git"}
    affected = item(entry(**fields), "< 1.0")
    assert kind(content(affected=[affected]), "2.4.0") == AUTHOR
    assert kind(content(affected=[affected]), "2.6.0") == NOT_AFFECTED


@pytest.mark.parametrize(
    ("own", "text", "expected"),
    [
        # 1.1.1a is later than 1.1.1 for OpenSSL, 1.1.1a1 is earlier for Python.
        ("1.1.1a", ">= 1.1.1", UNCLEAR),
        ("1.1.1", "< 1.1.1b", UNCLEAR),
        ("1.1.1b", "< 1.1.1c", YES),
        # The suffix counts too when one of them is shorter.
        ("8.4", "< 8.4.0-5", PARTIAL),
        ("8.4-custom", "< 8.4.0", UNCLEAR),
        ("8.4-rc1", "< 8.4.0", UNCLEAR),
        ("8.4.1.7", "< 8.4.1-hotfix2", UNCLEAR),
    ],
)
def test_suffix_that_can_change_the_order(own, text, expected):
    assert read_text(text).contains(parse(own)) == expected


def test_build_number_added_to_the_published_version():
    """5.2.0.1234 is a build of 5.2.0, for the NVD too."""
    assert kind(content([cpe(versionEndIncluding="5.2.0")]), "5.2.0.1234") == REVIEW
    assert kind(content([cpe(version="5.2.0")]), "5.2.0.1234") == REVIEW
    assert kind(content([cpe(versionEndExcluding="5.2.0")]), "5.2.0.1234") == NOT_AFFECTED
    assert kind(content([cpe(versionEndIncluding="5.1.9")]), "5.2.0.1234") == NOT_AFFECTED


@pytest.mark.parametrize(
    "bounds",
    [
        {"versionStartIncluding": "3.0", "versionEndExcluding": "2.0"},
        {"versionStartIncluding": "2.0", "versionEndExcluding": "2.0"},
        {"version": "2.4.41_and_earlier"},
    ],
)
def test_misread_cpe_never_gives_not_affected(bounds):
    assert kind(content([cpe(**bounds)]), "2.4.30") == REVIEW


def test_same_start_and_end():
    """ "From 22.5.1 to 22.5.1" also means "up to 22.5.1": older versions are not certain."""
    affected = item(entry("22.5.1", lessThanOrEqual="22.5.1"), defaultStatus="unaffected")
    author, both = content(affected=[affected]), cpe(versionEndIncluding="22.5.1")
    both = content([both], affected=[affected])
    assert kind(author, "22.5.1") == AUTHOR and kind(author, "22.5.2") == NOT_AFFECTED
    assert kind(author, "22.5.0") == REVIEW and kind(both, "22.5.0") == AFFECTED
    # The NVD only copied the single version: its "no" is not enough.
    copied = content([cpe(version="22.5.1")], affected=[affected])
    assert kind(copied, "22.5.0") == REVIEW and kind(copied, "22.5.2") == NOT_AFFECTED
    before = content(affected=[item(entry("22.5.1", lessThan="22.5.1"))])
    assert kind(before, "22.5.0") == REVIEW and kind(before, "22.5.1") == NOT_AFFECTED


def test_one_module_among_several():
    data = content(affected=[item("< 1.0"), item("< 3.0", product="other")])
    assert kind(data, "2.0.0") == NOT_AFFECTED
    assert kind(data, "2.0.0", chosen={TOOL, ("example", "other")}) == AUTHOR


@pytest.mark.parametrize(
    ("nvd", "author", "expected"),
    [
        ("2.0", "< 2.0", AFFECTED),
        ("2.0", "< 1.0", REVIEW),  # they do not agree
        ("1.0", "< 2.0", REVIEW),
        ("1.0", "< 1.0", NOT_AFFECTED),
        ("2.0", "unreadable text", AFFECTED),
        ("1.0", "unreadable text", REVIEW),  # a doubt is never hidden
    ],
)
def test_nvd_and_author_together(nvd, author, expected):
    data = content([cpe(versionEndExcluding=nvd)], affected=[item(author)])
    found = assess(data, "1.5.0", {TOOL}.__contains__)
    assert found.kind == expected
    assert ("do not agree" in found.reason) == (expected == REVIEW and "text" not in author)


def running_on(*matches):
    own = node(cpe(versionEndExcluding="2.0"))
    others = [match | {"vulnerable": False} for match in matches]
    return content({"operator": "AND", "nodes": [own, node(*others)]})


WINDOWS = cpe("windows", "-", part="o", vendor="microsoft")
LINUX = cpe("linux_kernel", "-", part="o", vendor="linux")
APPLIANCE = cpe("appliance", "-", part="h")


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (running_on(WINDOWS), NOT_AFFECTED),
        (running_on(WINDOWS, LINUX), AFFECTED),
        (running_on(LINUX), AFFECTED),
        (running_on(APPLIANCE), REVIEW),
        (running_on(WINDOWS, APPLIANCE), REVIEW),
        (content([cpe(target="windows")]), NOT_AFFECTED),
        (content([cpe(target="linux")]), AFFECTED),
        (content({"nodes": [node(cpe(), negate=True)]}), REVIEW),
        (content({"negate": True, "nodes": [node(cpe())]}), REVIEW),
        # Another product listed beside is not a condition.
        (content([cpe(versionEndExcluding="1.0"), cpe("other")]), NOT_AFFECTED),
        (content({"nodes": [node(cpe(), APPLIANCE, operator="AND")]}), REVIEW),
    ],
)
def test_conditions(data, expected):
    assert kind(data, "1.5.0") == expected


def test_condition_against_the_author():
    data = running_on(APPLIANCE)
    data["affected"] = [item("< 1.0")]
    assert kind(data, "1.5.0") == REVIEW
    data["affected"] = [item("< 2.0")]
    assert kind(data, "1.5.0") == AFFECTED


def test_product_that_is_only_a_condition_is_not_vulnerable():
    """A plugin that runs on the tool: the tool itself has no fault."""
    data = content([cpe("plugin"), cpe() | {"vulnerable": False}])
    assert names_of(data) == ({("example", "plugin")}, True)
    assert kind(data, "1.5.0") == NOT_AFFECTED


def test_content_that_cannot_be_read_is_to_review():
    assert kind(None, "1.0") == REVIEW
    broken = content([{"vulnerable": True, "criteria": "cpe:/a:example:tool"}])
    assert kind(broken, "1.0") == REVIEW
    assert names_of(broken) == (set(), False)


def test_name_that_is_lost_never_hides_the_others():
    broken = [{"vulnerable": True, "criteria": "cpe:2.3:a"}, cpe()]
    nameless = item(vendor="n/a", product="n/a", cpes=["cpe:2.3:a:x"])
    assert names_of(content(broken)) == ({TOOL}, False)
    assert names_of(content([cpe()], affected=[nameless])) == ({TOOL}, False)
    # The range of a malformed CPE is not known: it is never "not affected".
    cut = {"vulnerable": True, "criteria": "cpe:2.3:a:example:tool:1.0"}
    assert kind(content([cut]), "9.0") == REVIEW


def test_names():
    data = content(
        [cpe(r"node\.js", vendor=r"example\:x")],
        affected=[
            item(vendor="Example  Corp", product="Tool\nServer"),
            item(vendor="n/a", product="n/a"),
            item(vendor="Example", product="n/a", packageName="net/http"),
            item(vendor="n/a", product="Other", cpes=[cpe("named")["criteria"], 3]),
        ],
    )
    assert names_of(data)[0] == {
        ("example:x", "node.js"),
        ("example corp", "tool server"),
        ("example", "net/http"),
        ("", "other"),
        ("example", "named"),
    }


def test_details():
    data = content(
        [cpe(versionStartIncluding="1.0", versionEndExcluding="1.4"), cpe("other")],
        affected=[item("<= 1.3", entry("0", lessThan="9"), "some text", entry("5", "unaffected"))],
    )
    found = details(data, {TOOL}.__contains__, "1.2.0")
    assert found.products == [TOOL]
    assert found.nvd == ["≥ 1.0, < 1.4"]
    assert found.author == ["≤ 1.3", "< 9", "some text"]
    assert found.fixed == "1.4"
    many = content([cpe(version=f"1.{number}") for number in range(20)])
    assert details(many, {TOOL}.__contains__).nvd[-1] == "and 12 more"
    assert details(None, {TOOL}.__contains__).products == []
    assert str(Range()) == "all versions"


def test_versions_that_do_not_look_alike():
    data = [content([cpe(versionEndExcluding="1.4")]), None]
    assert looks_alike("1.9.0", data, {TOOL}.__contains__) is True
    assert looks_alike("5.2.0.1", data, {TOOL}.__contains__) is False
    assert looks_alike("5.2.0.1", [], {TOOL}.__contains__) is None


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("Node.js", "nodejs"),
        ("mysql_server", "mysql"),
        ("MySQL Server", "mysql"),
        ("cortex_xdr_agent", "cortexxdr"),
        ("server", "server"),
        ("***", ""),
    ],
)
def test_slug(name, expected):
    assert slug(name) == expected


def test_related_names():
    assert looks_related([["go"]], "go standard library", "net/http")
    assert looks_related([["http", "server"]], "example foundation", "example http server")
    assert not looks_related([["go"]], "google", "chrome")
    assert not looks_related([[]], "google", "chrome")


# Copies of what the author published

LIMITS = [
    {"version": "0", "lessThan": "1.21.9", "versionType": "semver", "status": "affected"},
    {"version": "1.22.0-0", "lessThan": "1.22.2", "versionType": "semver", "status": "affected"},
]
COPY = [row | {"versionType": "custom"} for row in LIMITS]
COMMIT = {"version": "4f1c2d3", "versionType": "git", "status": "affected"}
BOTH = {("example", "tool"), ("example", "tool extra"), ("acme", "tool")}


def copied(first=None, second=None, versions=COPY):
    author = item(*LIMITS, defaultStatus="unaffected", is_author=True) | (first or {})
    copy = item(*versions, vendor="acme", defaultStatus="unknown", is_author=False)
    return content(affected=[author, copy | (second or {})])


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("1.24.4", NOT_AFFECTED),
        ("1.22.2", NOT_AFFECTED),
        ("1.21.9", NOT_AFFECTED),
        ("1.22.1", AUTHOR),
        ("1.21.8", AUTHOR),
        ("1.2", AUTHOR),
    ],
)
def test_copy_with_an_unknown_default_adds_no_doubt(version, expected):
    assert kind(copied(), version, chosen=BOTH) == expected


@pytest.mark.parametrize(
    "data",
    [
        copied({"defaultStatus": "unknown"}),
        copied({"defaultStatus": ""}),
        copied(second={"is_author": True}),  # another product of the same author
        copied({"is_author": False}, {"is_author": True}),  # the doubt of the author itself
        copied({"is_author": False}),
        copied({"is_author": None}, {"is_author": None}),  # read by a former version
        copied({"platforms": ["Windows"]}),  # the author only spoke about another system
        copied(versions=COPY[:1]),
        copied(versions=[*COPY, {"version": "2.0 and some", "status": "affected"}]),
        copied(versions=[COPY[0], COPY[1] | {"lessThan": "1.22.3"}]),
        copied(versions=[COPY[0], COPY[1] | {"status": "unknown"}]),
        copied(versions=[COPY[0], COPY[1] | {"changes": [{"at": "1.24.0", "status": "affected"}]}]),
        copied(versions=[]),
        copied(second={"platforms": ["Linux"]}),
        # Two products of one vendor: it says itself that it does not know for the second one.
        copied(second={"vendor": "Example", "product": "Tool Extra"}),
        # Two texts that are not understood are not the same, even beside a clear answer.
        copied(
            {"versions": [*LIMITS, COMMIT]},
            versions=[*COPY, {"version": "2.0 and some", "status": "affected"}],
        ),
        copied({"versions": [*LIMITS, COMMIT]}, versions=[*COPY, COMMIT | {"version": "5e2d3c4"}]),
    ],
)
def test_what_is_not_an_exact_copy_is_still_a_doubt(data):
    assert kind(data, "1.24.4", chosen=BOTH) == REVIEW


def test_a_copy_can_forget_the_versions_before_the_release():
    data = copied(versions=[COPY[0], COPY[1] | {"version": "1.22.0"}])
    assert kind(data, "1.24.4", chosen=BOTH) == NOT_AFFECTED
    assert kind(data, "1.22.0-rc1", chosen=BOTH) == REVIEW
    # The copy is the one that names them: it is not a copy.
    first = {"versions": [LIMITS[0], LIMITS[1] | {"version": "1.22.0"}]}
    assert kind(copied(first), "1.24.4", chosen=BOTH) == REVIEW
    assert kind(copied(first), "1.22.0-rc1", chosen=BOTH) == REVIEW


def test_a_copy_only_counts_beside_a_product_of_the_component():
    assert kind(copied(), "1.24.4", chosen=("acme", "tool")) == REVIEW


def test_an_affected_copy_is_never_left_out():
    assert kind(copied(second={"defaultStatus": "affected"}), "1.24.4", chosen=BOTH) == AUTHOR


# An author who writes the name of the vendor as the product

LANGUAGE = {("[unknown]", "acmelang"), ("acmelang", "acme"), ("acmelang", "acme_tools")}


def listed(*nvd, vendor="[UNKNOWN]"):
    return content(
        list(nvd), affected=[item("1.10.6", "1.11.3", vendor=vendor, product="acmelang")]
    )


def acme(product="acme", **bounds):
    return cpe(product, vendor="acmelang", **bounds)


OLD = {"versionEndExcluding": "1.10.6"}
RECENT = {"versionStartIncluding": "1.11.0", "versionEndExcluding": "1.11.3"}


def test_the_nvd_can_confirm_the_no_of_an_author_who_names_the_vendor():
    data = listed(acme(**OLD), acme(**RECENT))
    assert kind(data, "1.24.4", chosen=LANGUAGE) == NOT_AFFECTED
    assert kind(data, "1.11.2", chosen=LANGUAGE) != NOT_AFFECTED
    assert kind(data, "1.10.5", chosen=LANGUAGE) != NOT_AFFECTED
    assert kind(data, "1.11.3", chosen=LANGUAGE) != NOT_AFFECTED  # the author names it


def test_the_nvd_does_not_confirm_anything_else():
    several = listed(acme(**OLD), acme("acme_tools", **OLD))
    assert kind(several, "1.24.4", chosen=LANGUAGE) == REVIEW
    # The other product is not one of the component.
    assert kind(several, "1.24.4", chosen=LANGUAGE - {("acmelang", "acme_tools")}) == REVIEW
    condition = listed(acme(**OLD), acme("acme_tools", **OLD) | {"vulnerable": False})
    assert kind(condition, "1.24.4", chosen=LANGUAGE) == REVIEW
    platform = listed(acme(**OLD), cpe("os", vendor="maker") | {"vulnerable": False})
    assert kind(platform, "1.24.4", chosen=LANGUAGE) == NOT_AFFECTED
    # Only named as a condition: the NVD does not describe it as affected.
    only = listed(acme(**OLD) | {"vulnerable": False}, cpe("os", vendor="maker"))
    assert kind(only, "1.24.4", chosen=LANGUAGE) == REVIEW
    other = listed(cpe("acme", vendor="someone", **OLD))
    assert kind(other, "1.24.4", chosen=LANGUAGE | {("someone", "acme")}) == REVIEW
    known = listed(acme(**OLD), vendor="Example")
    assert kind(known, "1.24.4", chosen=LANGUAGE | {("example", "acmelang")}) == REVIEW


def test_vendor_written_as_a_product():
    go = ("golang", "go")
    assert is_vendor_only(("[unknown]", "golang"), go, [go])
    assert not is_vendor_only(("株式会社", "golang"), go, [go])  # a vendor that is known
    assert is_vendor_only(("", "golang"), go, [go, go, ("debian", "debian_linux")])
    assert not is_vendor_only(("", "golang"), go, [go, ("golang", "http2")])
    assert not is_vendor_only(("", "go"), go, [go])
    assert not is_vendor_only(("", "***"), ("***", "go"), [("***", "go")])


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        ("acme", "tool enterprise", True),
        ("acme", "tool_enterprise", True),
        ("acme", "tool ee", True),
        ("acme", "tool pro", True),
        ("acme", "tool (enterprise)", True),
        ("acme", "tool enterprise server", True),
        ("acme", "tool enterprise edition (ee) 7.4", True),
        ("acme", "acme tool enterprise", True),
        ("other", "tool enterprise", False),
        ("[unknown]", "tool enterprise", False),
        ("acme", "tool", False),
        ("acme", "tool ce/ee", False),
        ("acme", "tool enterprise monitor", False),
        ("acme", "enterprise", False),
    ],
)
def test_paid_edition(vendor, product, expected):
    assert is_paid_edition(("acme", "tool"), (vendor, product)) is expected


def test_a_hostile_name_is_read_at_once():
    for name in ("community " * 20_000, "open_" * 40_000, "1." * 100_000, "(" * 200_000):
        start = time.monotonic()
        without_edition(name)
        assert time.monotonic() - start < 1


# Real texts of authors, with the versions that the publisher announced as fixed.
GHOSTCAT = item("Tool 9.0.0.M1 to 9.0.0.30", "8.5.0 to 8.5.50", "7.0.0 to 7.0.99")
BRANCHES = item(
    "Tool 10 10.0.0-M1 to 10.0.6", "Tool 9 9.0.0.M1 to 9.0.46", "Tool 8 8.5.0 to 8.5.66"
)
ONE_VERSION = item("Tool 10 10.0.3 to 10.0.4", "Tool 9 9.0.44", "Tool 8.5 8.5.64")
OLDER_THAN = item("All versions prior to Tool 6.15.0, 8.14.0, 10.14.0 and 11.3.0")
FIELDS = item(
    {"version": "Tool 9", "lessThan": "9.0.42", "status": "affected"},
    {"version": "Tool 8.5", "lessThan": "8.5.62", "status": "affected"},
)


def unknown_beyond(*limits):
    rows = [{"version": a, "lessThan": b, "status": "affected"} for a, b in limits]
    return item(*rows, defaultStatus="unknown")


def between(start, end):
    return cpe(versionStartIncluding=start, versionEndIncluding=end)


@pytest.mark.parametrize(
    ("author", "nvd", "fixed", "affected"),
    [
        (GHOSTCAT, [between("9.0.0", "9.0.30")], ["9.0.31", "9.0.120"], ["9.0.1", "9.0.30"]),
        (GHOSTCAT, [between("8.5.0", "8.5.50")], ["8.5.51"], ["8.5.0", "8.5.50"]),
        (BRANCHES, [between("9.0.1", "9.0.46")], ["9.0.48"], ["9.0.1", "9.0.46"]),
        (BRANCHES, [between("8.5.0", "8.5.66")], ["8.5.68"], ["8.5.0", "8.5.66"]),
        (ONE_VERSION, [cpe(version="9.0.44")], ["9.0.45"], ["9.0.44"]),
        (OLDER_THAN, [between("10.0.0", "10.13.0")], ["10.14.0", "20.5.1"], ["10.13.0"]),
        (OLDER_THAN, [between("6.0.0", "6.14.4")], ["6.15.0"], ["6.0.0", "6.14.4"]),
        (FIELDS, [between("9.0.1", "9.0.41")], ["9.0.42"], ["9.0.1", "9.0.41"]),
        (item("through 1.6.2"), [between("0", "1.6.2")], ["1.6.3"], ["1.6.2", "1.0.0"]),
        (item("2.9.x before 2.9.1"), [cpe(version="2.9.0")], ["2.9.1"], ["2.9.0"]),
        (item("before 2.9.18"), [between("0", "2.9.17")], ["2.9.18"], ["2.9.17", "1.0.0"]),
        (
            unknown_beyond(("1.29.0", "1.29.7"), ("0.5.15", "1.28.3")),
            [between("0.5.15", "1.28.2"), between("1.29.0", "1.29.6")],
            ["1.28.3", "1.29.7", "1.31.7"],
            ["1.20.0", "1.28.2", "1.29.6"],
        ),
    ],
)
def test_sentence_with_the_confirmation_of_the_nvd(author, nvd, fixed, affected):
    for version in fixed:
        assert kind(content(nvd, affected=[author]), version) == NOT_AFFECTED, version
        # The author alone never hides the CVE, and never weakens the NVD.
        assert kind(content(affected=[author]), version) == REVIEW, version
        assert kind(content([cpe(version="-")], affected=[author]), version) == REVIEW, version
        assert kind(content([cpe(version=version)], affected=[author]), version) == AFFECTED
    for version in affected:
        assert kind(content(nvd, affected=[author]), version) == AFFECTED, version
        # Even when the NVD forgets it.
        assert kind(content([cpe(version="99.0")], affected=[author]), version) == REVIEW, version


@pytest.mark.parametrize(
    ("author", "version"),
    [
        (GHOSTCAT, "8.0.53"),  # a branch that the author does not name
        (GHOSTCAT, "6.0.53"),
        (BRANCHES, "10.0"),  # not precise enough
        (OLDER_THAN, "9.11.0"),
        (item("All versions prior to Tool 6.15.0"), "8.13.0"),
        (item("through 1.6.2"), "2.0.0"),
        (unknown_beyond(("0", "1.28.3")), "1.30.0"),
        (unknown_beyond(("0.0.0", "1.28.3")), "1.30.0"),
        (unknown_beyond(("0.0.1", "1.28.3")), "1.30.0"),
        (unknown_beyond(("0.5.15", "1.28.3")), "1.30.0"),
        (unknown_beyond(("v0", "1.28.3")), "1.30.0"),
        (item("0.0.0 to 1.6.2"), "2.0.0"),
        (item("before 6.15.0", "prior to 6.15.0"), "8.13.0"),
        (item("before 6.14.0", "before 6.15.0"), "8.13.0"),
        # Cut, these two would seem to end before the installed version.
        (item(", ".join(f"1.{n}.0 to 1.{n}.9" for n in range(1, 60))), "1.59.5"),
        (item(", ".join(f"1.{n}.0 to 1.{n}.9" for n in range(1, 60))), "3.0.0"),
        (item("1.4.0" + " " * 300 + "and all later versions"), "1.5.0"),
        (ONE_VERSION, "8.5.65"),  # older than 9.0.44, that was perhaps the oldest one tested
        (item("8.x+", "9.x+"), "20.5.1"),
        (item("4.0.0 and higher"), "20.5.1"),
        (item("^6.0.0 || ^8.0.0"), "20.5.1"),
        (item("before 2.0 on some systems"), "3.0.0"),
        (item("Other 9.0.0 to 9.0.30"), "9.0.31"),
        (item("Tool Extra 9.0.0 to 9.0.30"), "9.0.31"),
        (item("12.3.2, 12.2.6, and 12.1.12"), "12.2.7"),  # affected, or fixed?
        (item("Fixed in 9.0.31"), "9.0.40"),
        (item("before 9.0.31", "9.x with an option"), "9.0.40"),
        (unknown_beyond(("1.29.0", "1.29.7")), "1.28.0"),
        (unknown_beyond(("1.29.0", "1.29.7"), ("1.0.0", "1.26.2")), "1.27.5"),
        (item("1.29.6", defaultStatus="unknown"), "1.29.7"),
        (item({"version": "0", "lessThan": "*", "status": "affected"}), "1.0.0"),
    ],
)
def test_doubt_is_never_hidden_by_the_nvd(author, version):
    assert kind(content([cpe(version="99.0")], affected=[author]), version) == REVIEW


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("9.0.0.M1 to 9.0.30", [("9.0.0.M1", "9.0.30", True)]),
        ("Tool 9 9.0.0-M1 to 9.0.43", [("9.0.0-M1", "9.0.43", True)]),
        ("Example Tool 7.0.0 to 7.0.9", [("7.0.0", "7.0.9", True)]),
        ("all 2.8.x before 2.8.4", [("2.8.x", "2.8.4", False)]),
        ("All versions of Tool 10 prior to 10.9.0", [("10", "10.9.0", False)]),
        ("before 7.11.2 and 6.8.15", [("", "7.11.2", False), ("", "6.8.15", False)]),
        ("1.0 to 1.4, 2.0 to 2.3", [("1.0", "1.4", True), ("2.0", "2.3", True)]),
        ("up to 1.4 and 1.6", None),
        ("before 1.4, maybe", None),
        ("1.4", None),
        ("", None),
        ("to", None),
    ],
)
def test_read_sentence(text, expected):
    assert read_sentence(text, ["Tool", "Example Tool"]) == expected


def test_fixed_version_of_a_sentence():
    found = details(content(affected=[item("Tool before 9.0.31")]), {TOOL}.__contains__, "9.0.1")
    assert (found.fixed, found.author) == ("9.0.31", ["Tool before 9.0.31"])


def test_unknown_of_the_author_needs_the_nvd_about_the_same_product():
    """The "no" of the NVD about the server says nothing about the client."""
    author = unknown_beyond(("1.29.0", "1.29.7"), ("1.0.0", "1.28.3"))
    client = content([cpe("tool_client", version="9.0")], affected=[author])
    both = {TOOL, ("example", "tool_client")}.__contains__
    found = assess(client, "1.31.0", both)
    assert found.kind == REVIEW
    assert found.reason == "The author of the CVE does not say clearly if this version is affected."


def test_a_hostile_sentence_is_read_at_once():
    for text in ("1.1 to " * 9_000, "all versions " * 9_000, "1." * 90_000, "before 1.1," * 9_000):
        start = time.monotonic()
        read_sentence(text, ["Tool", "1.1 " * 5_000])
        assert time.monotonic() - start < 1


def test_only_the_last_version_of_a_branch_is_named_by_node():
    """The author writes "from 22.22.3 to 22.22.3" for the whole branch, and the NVD copies it."""
    rows = [
        {"version": last, "lessThanOrEqual": last, "status": "affected"}
        for last in ("22.22.3", "24.16.0")
    ]
    data = content(
        [cpe(version="22.22.3"), cpe(version="24.16.0")],
        affected=[item(*rows, defaultStatus="unaffected")],
    )
    assert kind(data, "22.22.3") == AFFECTED
    for version in ("22.10.0", "24.0.0", "20.5.1"):
        assert kind(data, version) == REVIEW, version
    assert kind(data, "24.17.0") == NOT_AFFECTED


def test_names_of_the_author_and_of_the_nvd():
    data = content([cpe(), cpe("debian", part="o")], affected=[item("1.0")])
    assert author_names(data) == {("example", "tool")}
    assert described_by_nvd(data) == {TOOL}
    data["affected"].append(item("1.0", vendor="Other", is_author=False))
    assert author_names(data) == {("example", "tool")}
    for wrong in ({"product": None}, {"product": "n/a"}, "text"):
        assert author_names(content(affected=[item("1.0"), wrong])) == set()
    assert described_by_nvd(content([{"vulnerable": True, "criteria": "cpe"}])) is None
    assert described_by_nvd(content()) is None  # not analyzed
    assert described_by_nvd(content([cpe("debian", part="o")])) == set()  # only a system


@pytest.mark.parametrize("name", ["tool pro", "tool pro 7.4", "tool 7.4 pro", "tool_pro_7.4"])
def test_version_after_a_paid_edition_is_not_a_part_of_the_name(name):
    assert without_edition(name) == "tool pro" and paid_edition_of(name) == "tool"
    assert is_other_name(("acme", "tool pro"), ("acme", name), 0, 9)
    assert not is_other_name(("acme", "tool"), ("acme", name), 0, 9)


def test_unknown_version_of_an_author_is_not_probably_unaffected():
    rows = {"version": "1.0", "lessThan": "1.2", "status": "affected"}
    data = content(affected=[item(rows, defaultStatus="unknown")])
    assert assess(data, "1.4", {TOOL}.__contains__).reason.startswith(
        "The author of the CVE does not say"
    )


def branches(*rows, **fields):
    rows = [
        {"version": start, "status": "affected", "lessThan": end, "versionType": "custom"}
        for start, end in rows
    ]
    return item(*rows, defaultStatus="unknown", **fields)


# As F5 writes the CVEs of nginx: the last range contains the versions that have the fix.
WIDE = branches(("1.31.0", "1.31.11"), ("1.30.0", "1.30.9"), ("0.8.21", "*"))


@pytest.mark.parametrize(
    ("version", "alone", "with_no", "with_yes"),
    [
        ("1.30.9", REVIEW, NOT_AFFECTED, AFFECTED),
        ("1.31.11", REVIEW, NOT_AFFECTED, AFFECTED),
        ("1.30.8", AUTHOR, REVIEW, AFFECTED),  # before the fix of its branch
        ("1.28.0", AUTHOR, REVIEW, AFFECTED),  # no fix in its branch
        ("1.32.0", AUTHOR, REVIEW, AFFECTED),
        ("1.30.0", AUTHOR, REVIEW, AFFECTED),
    ],
)
def test_wide_range_beside_the_fix_of_the_branch(version, alone, with_no, with_yes):
    assert kind(content(affected=[WIDE]), version) == alone
    nowhere = content([cpe(versionEndExcluding="0.5")], affected=[WIDE])
    assert kind(nowhere, version) == with_no
    assert kind(content([cpe()], affected=[WIDE]), version) == with_yes


@pytest.mark.parametrize(
    "rows",
    [
        [("1.30.0", "1.30.9"), ("1.30.12", "1.30.14"), ("0.8.21", "*")],  # a second fault
        [("1.30.0", "1.30.9"), ("0.8.21", "2.0.0")],  # a range that ends later
        [("1.30.0", "text"), ("0.8.21", "*")],
        [("0.8.21", "*")],
    ],
)
def test_wide_range_without_a_certain_fix_is_affected(rows):
    data = content([cpe(versionEndExcluding="0.5")], affected=[branches(*rows)])
    assert kind(data, "1.30.10") == REVIEW


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("8.4.12", AFFECTED),
        ("8.4.13", NOT_AFFECTED),  # after the range of its branch, and the NVD confirms it
        ("9.7.4", NOT_AFFECTED),
        ("8.0.50", REVIEW),  # a branch that the author does not name
        ("9.0.1", REVIEW),
        ("8.4", REVIEW),
    ],
)
def test_ranges_of_several_branches(version, expected):
    """As Oracle writes them: the range of 9.7 says nothing about 8.4.13."""
    tables = [item("8.4.0-8.4.12", "9.7.0-9.7.3")]
    data = content(
        [
            cpe(versionStartIncluding="8.4.0", versionEndIncluding="8.4.12"),
            cpe(versionStartIncluding="9.7.0", versionEndIncluding="9.7.3"),
        ],
        affected=tables,
    )
    assert kind(data, version) == expected
    if expected == NOT_AFFECTED:
        assert kind(content(affected=tables), version) == REVIEW  # without the NVD


def test_single_versions_of_a_branch_are_not_a_range():
    data = content([cpe(version="8.4.10")], affected=[item("8.4.10", "8.4.12", "9.7.1")])
    assert kind(data, "8.4.13") == REVIEW


# Findings of the comparison with the lists of the publishers


def wide(*rows):
    """Ranges of an author: (start, end)."""
    return [{"version": start, "lessThan": end, "status": "affected"} for start, end in rows]


OVERLAPPING = wide(("1.29.2", "1.31.6"), ("1.30.4", "1.30.5"))


@pytest.mark.parametrize(
    ("version", "alone", "with_the_nvd"),
    [
        ("1.30.8", REVIEW, REVIEW),  # fixed in its branch, but the wide range has an end
        ("1.30.5", REVIEW, REVIEW),
        ("1.30.4", AUTHOR, REVIEW),
        ("1.30.1", AUTHOR, REVIEW),  # before the range of its branch, inside the wide one
        ("1.29.4", AUTHOR, REVIEW),  # its branch has no fix
        ("1.31.5", AUTHOR, REVIEW),
        ("1.31.6", NOT_AFFECTED, NOT_AFFECTED),
    ],
)
def test_wide_range_with_an_end_over_a_fixed_branch(version, alone, with_the_nvd):
    data = item(*OVERLAPPING, defaultStatus="unaffected")
    assert kind(content(affected=[data]), version) == alone
    clear = content([cpe(versionEndExcluding="1.2")], affected=[data])
    assert kind(clear, version) == with_the_nvd


def test_overlap_never_weakens_the_nvd():
    data = item(*OVERLAPPING, defaultStatus="unaffected")
    assert kind(content([cpe(versionEndExcluding="1.32")], affected=[data]), "1.30.8") == AFFECTED


def darwin(**fields):
    return item(*wide(("0", "1.4")), is_author=True, platforms=["darwin"], **fields)


def repeated(**fields):
    return item("1.2", is_author=False, defaultStatus="affected", vendor="Else", **fields)


BOTH_NAMES = {TOOL, ("else", "tool")}


def test_someone_else_forgets_the_system_of_the_author():
    """`CVE-2024-24787` of Go: only macOS, and a second table says "affected" without a system."""
    data = content(affected=[darwin(), repeated()])
    found = assess(data, "1.3", BOTH_NAMES.__contains__)
    assert found.kind == REVIEW and "only names other systems" in found.reason
    # Never closed: two sources do not agree.
    clear = content([cpe(versionEndExcluding="1.1")], affected=[darwin(), repeated()])
    assert kind(clear, "1.3", chosen=BOTH_NAMES) == REVIEW


@pytest.mark.parametrize(
    "items",
    [
        [darwin(), repeated(), item(*wide(("0", "1.4")), is_author=True)],  # and Linux elsewhere
        [darwin() | {"platforms": ["darwin", "linux"]}, repeated()],
        [darwin() | {"is_author": None}, repeated()],  # who wrote it is not known
        [repeated()],
    ],
)
def test_the_system_of_the_author_must_be_certain(items):
    assert kind(content(affected=items), "1.3", chosen=BOTH_NAMES) == AUTHOR


def test_an_affected_of_the_nvd_wins_over_the_system_of_the_author():
    data = content([cpe(versionEndExcluding="1.4")], affected=[darwin(), repeated()])
    assert kind(data, "1.3", chosen=BOTH_NAMES) == AFFECTED


@pytest.mark.parametrize("text", ["2.4.24, 2.4.25", "2.4.24 and 2.4.25", "2.4.24, and 2.4.25"])
@pytest.mark.parametrize(
    ("version", "alone", "with_the_nvd"),
    [
        ("2.4.24", AUTHOR, REVIEW),
        ("2.4.25", AUTHOR, REVIEW),
        ("2.4.10", REVIEW, REVIEW),  # perhaps not tested
        # Perhaps the text names the fixes, as GitLab does: a later version has them too.
        ("2.4.71", REVIEW, NOT_AFFECTED),
    ],
)
def test_list_of_versions_in_one_text(text, version, alone, with_the_nvd):
    data = item(text)
    assert kind(content(affected=[data]), version) == alone
    clear = content([cpe(versionEndExcluding="2.0")], affected=[data])
    assert kind(clear, version) == with_the_nvd


@pytest.mark.parametrize("default", ["", "unaffected", "unknown"])
@pytest.mark.parametrize("version", ["12.3.1", "12.2.0", "12.4.0", "11.0.0"])
def test_a_list_can_name_the_fixes(default, version):
    """`12.3.2, 12.2.6, and 12.1.12` of GitLab: 12.3.1 is affected."""
    fields = {"defaultStatus": default} if default else {}
    data = item("12.3.2, 12.2.6, and 12.1.12", **fields)
    assert kind(content(affected=[data]), version) == REVIEW


def test_a_long_list_is_not_read():
    text = ", ".join(f"1.{number}.0" for number in range(60))
    assert len(text) > 300 and read_list(text) is None
    assert read_list("2.4.24") is None and read_list("2.4.24, 2.4.25") == ["2.4.24", "2.4.25"]


MALFORMED = {"vulnerable": True, "criteria": "cpe:2.3:a:example:tool:1.0"}


@pytest.mark.parametrize(
    "affected", [[], [item("9.7.0-9.7.3")], [item("1.2", product="Tool Shell")]]
)
@pytest.mark.parametrize("is_negated", [False, True])
def test_a_malformed_cve_never_stops_the_comparison(affected, is_negated):
    data = content({"negate": is_negated, "nodes": [node(MALFORMED)]}, affected=affected)
    assert kind(data, "8.4.13") == REVIEW


def test_the_doubts_that_the_nvd_cannot_end_come_first():
    """A "no" of the NVD ends UNSAID and LIKELY_NO: they must not replace the others."""
    for strong in (ELSEWHERE, OVERLAP):
        for weak in (UNSAID, LIKELY_NO, NO):
            assert any_of([weak, strong]) == strong


def test_the_new_reasons_question_no_decision():
    for data in (content([cpe(version="-")]), content(affected=[item("9.7.0-9.7.3")])):
        found = assess(data, "8.4.13", {TOOL}.__contains__)
        assert lasting_reason(found.reason) == "The affected versions could not be compared."
    assert lasting_reason(OTHER_PRODUCT.format(name="x")) == "" == lasting_reason("")
    assert lasting_reason("It depends.") == "It depends."


@pytest.mark.parametrize("fields", [{"defaultStatus": "unknown"}, {"defaultStatus": "unaffected"}])
def test_an_author_with_a_default_status_says_something(fields):
    clear = content([cpe(versionEndExcluding="2.0")], affected=[item("9.7.0-9.7.3", **fields)])
    found = assess(clear, "8.4.13", {TOOL}.__contains__)
    assert "only names other branches" not in found.reason


def test_one_version_named_by_the_nvd_is_not_vague():
    data = content([cpe(version="-"), cpe(versionEndExcluding="2.0")])
    found = assess(data, "3.0", {TOOL}.__contains__)
    assert not is_vague(found)


@pytest.mark.parametrize(
    "text", ["2.4.24, 2.4", "2.4.24, or later", "2.4.24, 2.4.x", "2.4.24,", "2.4.24, 2.4.25 beta"]
)
def test_other_lists_are_not_read(text):
    clear = content([cpe(versionEndExcluding="2.0")], affected=[item(text)])
    assert kind(clear, "2.4.71") == REVIEW


def test_reasons_that_say_nothing_about_the_version():
    unknown = assess(content([cpe(version="-")]), "1.2", {TOOL}.__contains__)
    assert unknown.kind == REVIEW and "without any version" in unknown.reason and is_vague(unknown)
    other = content([cpe(versionEndExcluding="2.0")], affected=[item("9.7.0-9.7.3")])
    found = assess(other, "8.4.13", {TOOL}.__contains__)
    assert found.kind == REVIEW and "only names other branches" in found.reason and is_vague(found)
    # Not analyzed by the NVD: nothing speaks of this version either.
    alone = assess(content(affected=[item("9.7.0-9.7.3")]), "8.4.13", {TOOL}.__contains__)
    assert alone.kind == REVIEW and is_vague(alone)
    # Its own branch is named: it is another doubt.
    own = content([cpe(versionEndExcluding="2.0")], affected=[item("8.4.20-8.4.22")])
    assert not is_vague(assess(own, "8.4.13", {TOOL}.__contains__))


FAMILY = {("oracle", "mysql")}


@pytest.mark.parametrize(
    ("author_name", "is_told"),
    [
        (("Oracle Corporation", "MySQL Shell"), True),
        (("Oracle Corporation", "MySQL Server"), False),  # the same product
        (("Oracle Corporation", "Oracle MySQL Cluster"), True),
        (("Oracle Corporation", "Database"), False),
        (("Someone", "MySQL Shell"), False),
        (("n/a", "n/a"), False),
    ],
)
def test_product_of_the_author_beside_the_family_of_the_nvd(author_name, is_told):
    """It can be a function of the product: the "yes" stays, and the page tells it."""
    vendor, product = author_name
    data = content(
        [cpe("mysql", vendor="oracle", versionEndExcluding="8.1")],
        affected=[item("8.0.1", vendor=vendor, product=product, is_author=True)],
    )
    found = assess(data, "8.0.35", FAMILY.__contains__)
    assert found.kind == AFFECTED and ("names another one" in found.reason) == is_told


OUT_OF_ORDER = [{"at": "2.0", "status": "affected"}, {"at": "1.4", "status": "unaffected"}]
FIXES = [{"at": "2.4.9", "status": "unaffected"}, {"at": "2.0.5", "status": "unaffected"}]


@pytest.mark.parametrize(
    ("changes", "version", "expected"),
    [
        (OUT_OF_ORDER, "1.2", AUTHOR),
        (OUT_OF_ORDER, "1.5", NOT_AFFECTED),
        (OUT_OF_ORDER, "2.1", REVIEW),  # affected again: the last one of the list is not the last
        (OUT_OF_ORDER[::-1], "2.1", AUTHOR),
        # Two fixes, as the publishers of Vault and Nomad write them: the most recent one first.
        (FIXES, "2.0.4", AUTHOR),
        (FIXES, "2.4.0", REVIEW),
        (FIXES, "2.4.9", NOT_AFFECTED),
        (FIXES[::-1], "2.4.0", REVIEW),
        (FIXES[::-1], "2.4", REVIEW),  # not precise enough for the second fix
        (FIXES, "2.4", REVIEW),
        # Two statuses for the same version.
        ([{"at": "1.4", "status": "affected"}, {"at": "1.4", "status": "unaffected"}], "2", REVIEW),
        # The order of these two is not known.
        (
            [{"at": "1.4-x1", "status": "affected"}, {"at": "1.4-y2", "status": "unaffected"}],
            "2.1",
            REVIEW,
        ),
    ],
)
def test_changes_in_any_order(changes, version, expected):
    row = entry("1.0", lessThan="*", changes=changes)
    data = content(affected=[item(row, defaultStatus="unaffected")])
    assert kind(data, version) == expected


@pytest.mark.parametrize(
    "fields",
    [
        {"version": "1.0", "lessThan": "*", "changes": [{"at": "the next", "status": "affected"}]},
        {"version": "1.0", "lessThan": "*", "changes": [{"at": "1.4"}]},
        {"version": "1.0", "lessThan": "*", "changes": ["1.4"]},
        {"version": "all", "changes": [{"at": "1.4", "status": "affected"}]},
        {"version": "1.0", "changes": [{"at": "1.4", "status": "affected"}]},
    ],
)
def test_status_that_perhaps_changed_is_never_lost(fields):
    """It starts as "unaffected": this alone says nothing about what follows the change."""
    affected = item({"status": "unaffected"} | fields, defaultStatus="unaffected")
    assert kind(content(affected=[affected]), "2.1") == REVIEW


@pytest.mark.parametrize(
    ("criteria", "expected", "is_sure"),
    [
        ("cpe:/a:example:tool", {TOOL}, True),
        ("cpe:/a:example:tool:1.0::~~~node.js~~", {TOOL}, True),
        ("CPE:/A:Example:Tool:1.0", {TOOL}, True),
        (" cpe:/o:example:tool", {TOOL}, True),
        (" cpe:2.3:a:example:tool:*:*:*:*:*:*:*:*", {TOOL}, True),
        ("cpe:/a:example:web%2ftool", {("example", "web/tool")}, True),
        ("cpe:/a:example:tool%02", set(), False),  # a sign that stands for any text
        ("cpe:/tool:1", {("", "tool")}, True),  # real data: only the product
        ("cpe:/:example:tool:::extra", {TOOL}, True),  # real data: without its part
        ("", set(), True),  # it names nothing: nothing is lost
        (" N/A ", set(), True),
        ("cpe:/a:example", set(), False),
        ("cpe:/", set(), False),
        ("example tool", set(), False),
    ],
)
def test_names_in_the_old_format(criteria, expected, is_sure):
    data = content(affected=[item(vendor="Acme", product="Suite", cpes=[criteria])])
    assert names_of(data) == ({("acme", "suite"), *expected}, is_sure)


def test_product_only_named_in_the_old_format_is_compared():
    affected = item("< 2.0", product="Suite", cpes=["cpe:/a:example:tool:1.0"])
    assert kind(content(affected=[affected]), "1.5") == AUTHOR


def test_an_incomplete_version_is_never_better_than_the_complete_ones():
    """`2.4` can be each 2.4.x: when one of them is concerned, whatever the order of the changes."""
    points = ["2.1", "2.4.3", "2.4.7", "2.6"]
    complete = ["2.4.0", "2.4.3", "2.4.5", "2.4.7", "2.4.9"]
    number = 0
    for ats in (*combinations(points, 1), *combinations(points, 2), *combinations(points, 3)):
        for first, *new in product(["affected", "unaffected"], repeat=len(ats) + 1):
            changes = [{"at": at, "status": one} for at, one in zip(ats, new, strict=True)]
            for order in permutations(changes):
                row = entry("0", lessThan="3.0", status=first, changes=list(order))
                data = content(affected=[item(row, defaultStatus="unaffected")])
                reached = [
                    ([first] + [one for at, one in zip(ats, new, strict=True) if at <= version])[-1]
                    for version in complete
                ]
                if "affected" in reached:
                    number += 1
                    assert kind(data, "2.4") != NOT_AFFECTED, (first, order)
    assert number > 100


@pytest.mark.parametrize(
    ("package", "product", "expected"),
    [
        ("tool", "Example Linux 9", {"tool"}),
        ("tool:20/tool", "Example Linux 9", {"tool"}),  # a stream of modules
        ("Tool22", "Example Linux 9", {"tool", "tool22"}),
        ("org.example:tool", "Example Suite", {"tool"}),
        ("tool-server", "Example Linux 9", {"tool"}),
        ("example.com/someone/tool", "Someone SDK", {"examplecomsomeonetool"}),  # other software
        ("https://example.com/tool", "Example Suite", set()),
        ("tool", "Tool", set()),  # nothing more than the name of the product
        ("n/a", "Example Linux 9", set()),
        ("", "Example Linux 9", set()),
    ],
)
def test_names_of_the_packages(package, product, expected):
    data = content(affected=[item(vendor="Acme", product=product, packageName=package)])
    assert set(packages_of(data)) == expected
    assert names_of(data)[0] == {("acme", product.lower())}
    assert all(shown == f"Acme / {package}" for shown in packages_of(data).values())
