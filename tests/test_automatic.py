"""Products chosen without a person: what is certain, what is not, and what a person decides."""

from datetime import date, timedelta

import pytest
from django.utils import timezone

from audit.models import AuditEntry
from catalog.inclusions import inclusion_text, parse_inclusion
from catalog.loader import check_references, load, parse
from catalog.models import Component
from jobs.models import Job
from jobs.services import Interrupted, call_all
from lifecycle import automatic as eol
from lifecycle import services as lifecycle
from lifecycle.models import Import, Product, ProductMatch
from lifecycle.rules import Suggester
from matching import automatic, choices, compare
from matching.models import CheckedVersion, Choice, Decision, Name, Refusal
from matching.rules import is_one_product, is_other_name, own_name
from matching.verdict import RULES
from nvd.models import Vulnerability

from .nvd_files import cve
from .test_catalog import form_data
from .test_matching import (  # noqa: F401
    author,
    cpe,
    decide,
    found,
    install,
    nvd,
    publish,
    save,
    show,
)
from .test_nvd_import import clock, imported, site, work  # noqa: F401

NOW = "2026-12-27T00:00Z"
LATER = {"modified": "2026-12-27T11:30:00.000"}


# Rules


def test_an_agent_is_not_the_software():
    assert own_name("mysql_server") == own_name("MySQL") == own_name("mysql_docker") == "mysql"
    assert own_name("portainer-agent") == "portaineragent" and own_name("server") == "server"


@pytest.mark.parametrize(
    ("vendors", "groups", "expected"),
    [
        ({1: "a"}, [], True),
        ({1: "a", 2: "A"}, [], True),
        ({1: "a", 2: "b"}, [], False),
        ({1: "a", 2: "b"}, [{1, 2, 9}], True),
        ({1: "a", 2: "b", 3: "c"}, [{1, 2}], False),
        ({1: "a", 2: "b", 3: "c"}, [{2, 3}, {1, 2}], True),
        ({1: "a", 2: "b", 3: "c", 4: "d"}, [{1, 2}, {3, 4}], False),
        ({}, [], False),
    ],
)
def test_several_vendors_of_one_product(vendors, groups, expected):
    assert is_one_product(vendors, groups) is expected


@pytest.mark.parametrize(
    ("chosen", "other", "shared", "total", "expected"),
    [
        (
            ("apache", "http_server"),
            ("apache software foundation", "apache http server"),
            5,
            5,
            True,
        ),
        (("apache", "http_server"), ("oracle", "http_server"), 23, 115, False),
        (("oracle", "mysql"), ("oracle", "mysql_server"), 40, 435, True),  # the same vendor
        (("a", "tool"), ("b", "tool"), 1, 2, True),
        (("a", "tool"), ("b", "tool"), 49, 99, False),
        (("a", "tool"), ("b", "tool"), 0, 0, False),
        (("oracle", "mysql"), ("oracle", "mysql_client"), 9, 9, False),
        # An edition, or a version, at the end of the name.
        (("f5", "nginx"), ("f5", "nginx open source"), 0, 5, True),
        (("f5", "nginx"), ("f5", "nginx_open_source"), 0, 5, True),
        (("a", "tool"), ("a", "tool oss"), 0, 5, True),
        (("a", "tool"), ("a", "a tool - community edition"), 0, 5, True),
        (("a", "tool"), ("a", "tool ce"), 0, 5, True),
        (("a", "tool"), ("a", "tool 7.4"), 0, 5, True),
        (("a", "tool"), ("b", "tool oss"), 1, 5, False),  # another vendor
        (("a", "tool"), ("a", "tool plus"), 0, 5, False),
        (("a", "tool"), ("a", "tool enterprise"), 5, 5, False),
        (("a", "tool"), ("a", "tool 2"), 0, 5, False),  # can be another product
        (("a", "tool"), ("a", "toolce"), 0, 5, False),
        (("a", "tool"), ("a", "tool open source connector"), 0, 5, False),
        (("a", "tool"), ("a", "open source"), 0, 5, False),
        (("a", "tool"), ("a", "_ce"), 0, 5, False),
    ],
)
def test_name_given_by_someone_else(chosen, other, shared, total, expected):
    assert is_other_name(chosen, other, shared, total) is expected


SITE = Suggester(
    [
        ("mysql", "MySQL", [], ["pkg:deb/debian/mysql-server"]),
        ("python", "Python", [], []),
        ("openjdk", "OpenJDK", ["jdk"], ["pkg:deb/debian/openjdk-17-jre-headless"]),
        ("other-jdk", "Other", ["jdk"], []),
        ("tool", "Tool", [], ["pkg:deb/debian/tool"]),
        ("fork", "Fork", [], ["pkg:deb/debian/fork"]),
    ]
)


@pytest.mark.parametrize(
    ("name", "hint", "package", "expected"),
    [
        ("xtrabackup", "mysql", "percona-xtrabackup", "mysql"),
        ("mysql_server", "", "x", "mysql"),
        ("python3", "", "x", "python"),
        ("tool_agent", "", "x", None),
        ("tool_docker", "", "x", "tool"),
        ("tool", "", "tool", "tool"),
        ("tool", "", "fork", None),  # the name and the package do not agree
        ("java", "", "openjdk-17-jre-headless", None),
        ("jdk", "", "x", None),  # an alias of two products
        ("anything", "jdk", "x", None),
        ("unknown", "missing", "x", None),
    ],
)
def test_certain_product_of_endoflife(name, hint, package, expected):
    assert SITE.reliable(name, hint, [("package", package)])[0] == expected


def test_product_of_the_dates_is_not_always_the_software():
    targets = [("package", "percona-xtrabackup")]
    assert not SITE.names_it("mysql", "xtrabackup", targets)
    assert SITE.names_it("mysql", "mysql_server", targets)
    assert not SITE.names_it("mysql", "mysql_client", targets)  # a client is another software
    assert SITE.names_it("mysql", "database", [("package", "mysql-server")])


# Catalog


@pytest.mark.parametrize("value", ['"a / b"', "[1]", '["a"]', '["a / "]', '[" / b"]', '["a/b"]'])
def test_wrong_names_in_the_catalog(value):
    with pytest.raises(ValueError, match="cve"):
        parse(f'[tool]\ncve = {value}\ndetectors = [{{ package = "tool" }}]\n')


@pytest.mark.django_db
def test_names_of_the_catalog_follow_the_file():
    text = '[tool]\n{}detectors = [{{ package = "tool" }}]\n'
    load(parse(text.format("")))
    load(parse(text.format('cve = ["Example / My Tool"]\n')))
    assert Component.objects.get().cve_names == [["example", "my tool"]]
    load(parse(text.format("")))
    assert Component.objects.get().cve_names == []


# Products of the CVEs


@pytest.fixture
def run(clock):  # noqa: F811
    def do():
        clock.now += timedelta(minutes=1)
        call_all([eol.update, compare.request])
        work()
        clock.now += timedelta(minutes=1)

    return do


@pytest.fixture
def one(imported, publish):  # noqa: F811
    """One product, whose author has another name. Another vendor has the same name."""
    publish(
        cve(
            "CVE-2026-0010",
            **nvd(cpe(versionEndExcluding="1.4")),
            **author("< 1.4", "Example Tool", "Example Foundation"),
        ),
        cve("CVE-2026-0011", **author("< 1.4", "Example Tool", "Example Foundation")),
    )


def chosen():
    return {str(row): row.is_automatic for row in Choice.objects.all()}


def test_same_name_then_the_name_of_the_author(one, install, run, show):  # noqa: F811
    row = install()
    run()
    assert chosen() == {"example / tool": True, "example foundation / example tool": True}
    assert set(found(row)) == {"CVE-2026-0010", "CVE-2026-0011"}
    assert choices.waiting() == {}
    reasons = dict(Choice.objects.values_list("vendor", "reason"))
    assert reasons["example"] == automatic.SAME_NAME
    assert "other name of example / tool" in reasons["example foundation"]
    entry = AuditEntry.objects.get(action="NVD products chosen automatically")
    assert entry.author is None and "example / tool" in entry.details["products"][1]
    assert entry.details["products"][0] == "not decided" and entry.details["reason"]


def test_nothing_is_written_when_nothing_changes(one, install, run, publish):  # noqa: F811
    install()
    run()
    entries, decision = AuditEntry.objects.count(), Decision.objects.get()
    checked = CheckedVersion.objects.get()
    assert not automatic.is_needed()
    publish(cve("CVE-2026-0099", **nvd(cpe("unrelated", "nobody", versionEndExcluding="9"))))
    run()
    after = Decision.objects.get()
    assert after.serial > decision.serial and after.decided_at == decision.decided_at
    assert AuditEntry.objects.count() == entries and CheckedVersion.objects.get() == checked


def test_homonym_that_can_concern_is_signaled(one, install, run, publish, show):  # noqa: F811
    row = install("1.9.0")
    run()
    assert "None found" in show(row)[0]
    publish(cve("CVE-2026-0050", **LATER, **nvd(cpe(vendor="new", versionEndExcluding="1.5"))))
    run()
    assert choices.waiting() == {}  # none of its CVEs can concern 1.9.0
    publish(cve("CVE-2026-0051", **LATER, **nvd(cpe(vendor="new", versionEndExcluding="9"))))
    run()
    assert "new / tool" not in chosen()
    assert "new / tool" in choices.waiting()[row.component_id]
    page = show(row)[0]
    assert "To decide" in page and "new / tool" in page and "None found" not in page


def test_new_name_of_the_same_product_is_added(one, install, run, publish):  # noqa: F811
    install()
    run()
    both = nvd(
        cpe(versionEndExcluding="1.4"), cpe("tool", "example_inc", versionEndExcluding="1.4")
    )
    publish(cve("CVE-2026-0052", **LATER, **both))
    run()
    assert chosen()["example_inc / tool"] is True


def test_edition_that_is_the_product(one, install, run, publish, show):  # noqa: F811
    """Its author writes `tool open source`, that no CVE links to `tool`."""
    row = install("1.2.0")
    run()
    assert "CVE-2026-0060" not in found(row)
    publish(
        cve("CVE-2026-0060", **LATER, **author("< 1.4", "Tool Open Source", "Example")),
        cve("CVE-2026-0061", **LATER, **nvd(cpe("tool_oss", versionEndExcluding="1.4"))),
        cve("CVE-2026-0062", **LATER, **nvd(cpe("tool_connector", versionEndExcluding="1.4"))),
    )
    run()
    assert chosen()["example / tool open source"] and chosen()["example / tool_oss"]
    assert {"CVE-2026-0060", "CVE-2026-0061"} <= set(found(row))
    assert "CVE-2026-0062" not in found(row) and choices.waiting() == {}


def test_names_of_a_vendor_are_followed(imported, publish, install, run):  # noqa: F811
    """`example tool` is another name of `foundation / tool`, then `example / tool` of this one."""
    both = nvd(cpe("tool", "foundation", versionEndExcluding="9")) | author(
        "< 9", "Example Tool", "Example"
    )
    publish(
        cve("CVE-2026-0070", **both),
        cve("CVE-2026-0071", **author("< 9", "Tool", "Example")),
        cve("CVE-2026-0072", **author("< 9", "Example_Tool", "Example")),
    )
    fields = {"label": "Tool", "identifiers": ["cpe:2.3:a:foundation:tool"], "confirmed_at": NOW}
    Product.objects.create(name="tool", **fields)
    Import(generated_at=NOW, succeeded_at=NOW).save()
    row = install("1.2.0")
    run()
    assert set(found(row)) == {"CVE-2026-0070", "CVE-2026-0071", "CVE-2026-0072"}
    assert choices.waiting() == {}


def test_paid_edition_is_only_signaled(one, install, run, publish, show):  # noqa: F811
    row = install("1.2.0")
    paid = "Tool Enterprise"
    publish(
        # The product itself has it too, or it is about versions that are numbered otherwise.
        cve(
            "CVE-2026-0080",
            **LATER,
            **(nvd(cpe(versionEndExcluding="1.4")) | author("< 1.4", paid, "Example")),
        ),
    )
    run()
    assert choices.waiting() == {} and "example / tool enterprise" not in chosen()
    publish(cve("CVE-2026-0081", **LATER, **author("< 1.4", paid, "Example")))
    run()
    assert "paid edition of example / tool" in choices.waiting()[row.component_id]
    assert "example / tool enterprise" not in chosen() and "CVE-2026-0081" not in found(row)
    assert "None found" not in show(row)[0]


def test_paid_edition_with_its_own_versions(one, install, run, publish):  # noqa: F811
    install("1.2.0")
    publish(cve("CVE-2026-0082", **LATER, **author("< 2019.8", "Tool Enterprise", "Example")))
    run()
    assert choices.waiting() == {}


def test_edition_for_the_list_of_a_person(one, install, decide, run, publish, show):  # noqa: F811
    row = install("1.2.0")
    decide(row, TOOL)
    assert choices.waiting() == {}
    publish(cve("CVE-2026-0083", **LATER, **author("< 1.4", "Tool Community Edition", "Example")))
    run()
    assert "example / tool community edition" in choices.waiting()[row.component_id]
    assert "example / tool community edition" not in chosen()
    labels = {row.label for row in choices.candidates(row.component)}
    assert "example / tool community edition" in labels


@pytest.mark.parametrize("name", ["Tool Enterprise", "Tool Enterprise Server 11.5", "Tool EE"])
def test_paid_edition_between_two_versions(one, install, run, publish, name):  # noqa: F811
    """Only the major versions 8 and 11 are written: 10.2 is between them."""
    row = install("10.2.0")
    entry = {"version": "8.0", "lessThan": "11.5", "status": "affected"}
    item = {"vendor": "Example", "product": name, "versions": [entry]}
    data = [{"source": "x", "affectedData": [item]}]
    publish(cve("CVE-2026-0084", **LATER, affected=data))
    run()
    assert "paid edition of" in choices.waiting()[row.component_id]


@pytest.mark.parametrize("name", ["Tool Open Source", "Tool Enterprise"])
@pytest.mark.parametrize("vendor", ["Elsewhere", "[UNKNOWN]"])
def test_edition_of_another_vendor(one, install, run, publish, show, vendor, name):  # noqa: F811
    row, label = install("1.2.0"), f"{vendor} / {name}".lower()
    run()
    publish(cve("CVE-2026-0085", **LATER, **author("< 1.4", name, vendor)))
    run()
    assert label in choices.waiting()[row.component_id]
    assert label not in chosen() and "None found" not in show(row)[0]


def test_two_components_wait_for_the_same_edition(one, install, decide, publish):  # noqa: F811
    rows = [install("1.2.0", name="tool"), install("1.2.0", name="tool-oss")]
    for row in rows:
        decide(row, TOOL)
    publish(cve("CVE-2026-0088", **LATER, **author("< 1.4", "Tool OSS", "Example")))
    assert choices.waiting().keys() == {row.component_id for row in rows}


def test_everything_is_evaluated_again_after_the_editions():
    """A former installation keeps its former choices and results without these numbers."""
    assert automatic.CRITERIA >= 3 and RULES >= 11


def test_names_of_an_unknown_vendor_are_not_followed(imported, publish, install, run):  # noqa: F811
    both = nvd(cpe("tool", "example", versionEndExcluding="9")) | author("< 9", "Tool", "[UNKNOWN]")
    publish(cve("CVE-2026-0090", **both))
    publish(cve("CVE-2026-0091", **LATER, **author("< 9", "Tool OSS", "N/A")))
    row = install("1.2.0")
    run()
    assert "unknown vendor / tool oss" not in chosen()
    assert "tool oss" in choices.waiting()[row.component_id]


@pytest.mark.parametrize("name", ["Tool Open Source", "Tool Enterprise"])
def test_list_made_before_the_editions(one, install, decide, publish, admin_client, name):  # noqa: F811
    """The name was there, but the page did not display it: the person is told once."""
    publish(cve("CVE-2026-0086", **LATER, **author("< 1.4", name, "Example")))
    row = install("1.2.0")
    decide(row, TOOL)
    assert not Decision.objects.get().is_automatic
    assert choices.waiting() == {}  # it was among the suggestions
    Decision.objects.update(key="")
    assert name.lower() in choices.waiting()[row.component_id]
    labels = {row.label for row in choices.candidates(row.component)}
    assert f"example / {name.lower()}" in labels
    decide(row, TOOL)
    assert choices.waiting() == {}
    publish(cve("CVE-2026-0087", **LATER, **author("< 9", "Tool EE", "Example")))
    assert "example / tool ee" in choices.waiting()[row.component_id]


def test_identifier_of_the_product_of_the_dates(imported, publish, install, run):  # noqa: F811
    publish(
        cve("CVE-2026-0020", **nvd(cpe("http_server", versionEndExcluding="9"))),
        cve("CVE-2026-0021", **nvd(cpe("web", "homonym", versionEndExcluding="1"))),
    )
    fields = {"label": "Web", "identifiers": ["cpe:2.3:a:example:http_server"], "confirmed_at": NOW}
    Product.objects.create(name="web", **fields)
    Import(generated_at=NOW, succeeded_at=NOW).save()
    row = install(name="web")
    run()
    assert ProductMatch.objects.get().is_automatic
    assert chosen() == {"example / http_server": True}
    # Only the catalog gives it to the backup tool: it has its dates, not its CVEs.
    other = install(name="backup")
    Component.objects.filter(pk=other.component_id).update(eol_hint="web")
    run()
    assert ProductMatch.objects.get(component=other.component_id).product.name == "web"
    assert found(other) == {} and other.component_id in choices.waiting()
    assert row.component_id not in choices.waiting()


def test_names_of_the_catalog_come_first(one, install, run, publish, show):  # noqa: F811
    publish(cve("CVE-2026-0022", **LATER, **nvd(cpe("suite", versionEndExcluding="9"))))
    row = install("7.0")
    names = [["example", "suite"], ["example", "typing error"]]
    Component.objects.update(cve_names=names)
    run()
    assert chosen() == {"example / suite": True}
    assert "used by no CVE: example / typing error" in Decision.objects.get().note
    # Corrected in the file: what depended on it is replaced.
    Component.objects.update(cve_names=[["example", "typing error"]])
    run()
    assert "example / suite" not in chosen()
    assert "example / tool" in chosen() and found(row) == {}


def test_change_of_the_detectors(one, install, run):  # noqa: F811
    row = install()
    run()
    row.component.detectors.create(type="docker", target="example/fork")
    run()
    assert chosen()["example / tool"] and choices.waiting() == {}
    Component.objects.update(name="renamed")
    run()
    assert chosen() == {} and found(row) == {}
    assert choices.waiting() == {
        row.component_id: "No product of the CVEs is certain for this component."
    }


# Code of other software


def test_inclusion_is_one_line_of_text():
    assert parse_inclusion(" mysql_server ") == ["mysql_server", []]
    assert parse_inclusion("Tool: InnoDB,  C API") == ["Tool", ["InnoDB", "C API"]]
    assert parse_inclusion("Oracle / MySQL_Server: a") == ["oracle / mysql_server", ["a"]]
    assert inclusion_text(["a / b", ["c", "d"]]) == "a / b: c, d"
    for wrong in ("", " / b", "a / ", ": x", "a: ,", "x" * 301):
        with pytest.raises(ValueError, match="enter"):
            parse_inclusion(wrong)


def test_included_code_in_the_catalog(db):
    text = '[tool]\nincludes = {}\ndetectors = [{{ package = "tool" }}]\n'
    for wrong in ('"a"', "[1]", '[" / b"]'):
        with pytest.raises(ValueError, match="tool"):
            parse(text.format(wrong))
    with pytest.raises(ValueError, match="names no other component"):
        check_references(parse(text.format('["missing"]')))
    load(parse(text.format('["example / tool: x"]')))
    assert Component.objects.get().includes == [["example / tool", ["x"]]]
    Component.objects.update(includes=[], includes_by_hand=True)
    load(parse(text.format('["example / tool: x"]')))
    assert Component.objects.get().includes == []


def test_included_code_in_the_interface(admin_client, db):
    Component.objects.create(name="MySQL_server")
    component = Component.objects.create(name="tool")
    component.detectors.create(type="package", target="tool")
    url = f"/components/{component.pk}/"
    data = form_data("tool", name="tool", saved=[component.detectors.get()])
    for wrong in ("missing", "tool", " / x"):
        page = admin_client.post(url, {**data, "contains": wrong})
        assert page.status_code == 200 and page.context["form"].errors["contains"]
    lines = "mysql_server: InnoDB\r\n\r\nexample / tool"
    assert admin_client.post(url, {**data, "contains": lines}).status_code == 302
    component.refresh_from_db()
    assert component.includes == [["MySQL_server", ["InnoDB"]], ["example / tool", []]]
    assert component.includes_by_hand
    entry = AuditEntry.objects.filter(action="component updated").first()
    assert entry.details["contains code of"][1] == "MySQL_server: InnoDB; example / tool"
    assert "MySQL_server: InnoDB" in admin_client.get(url).content.decode()
    assert "Contains code of MySQL_server" in admin_client.get("/components/").content.decode()


@pytest.fixture
def backup(one, install, run, publish):  # noqa: F811
    """A component with its own product, whose CVEs do not concern the version."""
    publish(cve("CVE-2026-0022", **LATER, **nvd(cpe("backup", versionEndExcluding="1.0"))))
    Vulnerability.objects.update(description="Some description")
    row = install("1.2.0", name="backup")
    run()
    return row


BOTH = {"CVE-2026-0010", "CVE-2026-0011"}


@pytest.mark.parametrize("about", [[], ["DESCRIPTION", "x"], ["InnoDB"]])
@pytest.mark.parametrize("name", ["tool", "example / tool"])
def test_code_of_another_component_or_product(backup, run, show, name, about):  # noqa: F811
    assert found(backup) == {} and "None found" in show(backup)[0]
    assert "are not detected" in show(backup)[0]
    # Not installed anywhere: its products are chosen all the same.
    Component.objects.create(name="tool")
    Component.objects.filter(name="backup").update(includes=[[name, about]])
    assert "not compared yet" in show(backup)[0] and "None found" not in show(backup)[0]
    run()
    expected = set() if about == ["InnoDB"] else BOTH
    assert found(backup) == dict.fromkeys(expected, "review")
    page, detail = show(backup)
    assert "None found" not in page and f"contains code of {name}" in page
    assert ("The version of this code is not known" in detail) is bool(expected)
    Component.objects.update(includes=[])
    run()
    assert found(backup) == {} and "None found" in show(backup)[0]


def test_software_declared_only_in_the_interface(one, admin_client, install, run, show):  # noqa: F811
    """Nothing in a catalog file: a person writes everything in the form."""
    page = admin_client.post("/components/new/", form_data("acme", name="acme"))
    assert page.status_code == 302
    row = install("1.2.0", name="acme")
    run()
    page = show(row)[0]  # no product of the NVD has this name
    assert "To decide" in page and "None found" not in page
    data = form_data("acme", name="acme", saved=[row.component.detectors.get()])
    url = f"/components/{row.component_id}/"
    assert admin_client.post(url, {**data, "contains": "example / tool"}).status_code == 302
    run()
    assert set(found(row)) == BOTH and "2 to review" in show(row)[0]


def test_versions_are_compared_with_the_same_numbers_only(backup, install, run):  # noqa: F811
    new = install("1.9.0", name="backup", server="web-2")
    Component.objects.create(name="tool")
    Component.objects.filter(name="backup").update(includes=[["tool", []]])
    run()
    assert CheckedVersion.objects.get(version="1.9.0").results.filter(closed_at=None).count() == 2
    Product.objects.create(name="tool", label="Tool", confirmed_at=NOW)
    Component.objects.update(eol_hint="tool")  # both follow the dates of the same product
    run()
    results = {
        checked.version: checked.results.filter(closed_at=None).count()
        for checked in CheckedVersion.objects.filter(component=new.component)
    }
    assert results == {"1.2.0": 2, "1.9.0": 0}


def test_code_that_is_not_known(backup, run, show):  # noqa: F811
    for name in ("deleted", "nobody / nothing"):
        Component.objects.filter(name="backup").update(includes=[[name, []]])
        run()
        page = show(backup)[0]
        assert "whose products are not known" in page and "None found" not in page
        # Its own product was compared.
        assert "Not complete" in page and "Nothing was found in what was compared" in page


@pytest.mark.parametrize("code", [["nobody / nothing", []], ["example / tool", ["InnoDB"]]])
def test_code_alone_is_never_told_as_a_comparison(one, install, run, show, code):  # noqa: F811
    """Without a product of its own, whether the code of the other one is known or not."""
    row = install("1.9.0", name="acme")
    Component.objects.filter(pk=row.component_id).update(includes=[code])
    run()
    for page in show(row):
        assert "It contains code of" in page and "None found" not in page
        assert "Not checked" in page and "Nothing was found in what was compared" not in page


def test_what_is_compared_in_part_is_never_not_checked_too(one, install, decide, run, admin_client):  # noqa: F811
    row = install("1.9.0")
    decide(row, TOOL)
    Component.objects.filter(pk=row.component_id).update(includes=[["nobody / nothing", []]])
    run()
    pages = ["/software/", f"/software/{row.component_id}/", "/dashboards/places/"]
    for url in [
        *pages,
        f"/dashboards/server/?server={row.server_id}",
        f"/servers/{row.server_id}/",
    ]:
        page = admin_client.get(url).content.decode().partition("<table")[2]
        assert "Not complete" in page and "whose products are not known" in page, url
        assert "Not checked" not in page, url


def test_included_code_without_any_own_product(backup, decide, run, show):  # noqa: F811
    Component.objects.create(name="tool")
    Component.objects.filter(name="backup").update(includes=[["tool", []]])
    backup.component.refresh_from_db()
    decide(backup)  # no product applies
    run()
    assert set(found(backup)) == BOTH and "2 to review" in show(backup)[0]


def test_new_cve_of_the_included_code(backup, run, publish):  # noqa: F811
    Component.objects.filter(name="backup").update(includes=[["example / tool", []]])
    run()
    publish(cve("CVE-2026-0054", **LATER, **nvd(cpe(versionEndExcluding="1.4"))))
    assert "CVE-2026-0054" in found(backup)


def test_whole_vendor_in_the_catalog(imported, publish, install, run):  # noqa: F811
    """Go publishes one product for each module."""
    publish(
        cve("CVE-2026-0030", **author("< 1.4", "net/http", "Lang standard library")),
        cve("CVE-2026-0033", **nvd(cpe("lang", "lang", versionEndExcluding="1.4"))),
    )
    row = install(name="lang")
    names = '["lang / lang", "lang standard library / *", "nobody / *"]'
    load(parse(f'[lang]\ncve = {names}\ndetectors = [{{ package = "lang" }}]\n'))
    run()
    assert set(found(row)) == {"CVE-2026-0030", "CVE-2026-0033"}
    assert "nobody / *" in Decision.objects.get().note
    publish(cve("CVE-2026-0031", **LATER, **author("< 1.4", "new", "Lang standard library")))
    assert "CVE-2026-0031" in found(row)


# A person decides


def boxes(*names):
    return [f"name:{choices.Name.objects.get(vendor=v, product=p).pk}" for v, p in names]


TOOL, OTHER = ("example", "tool"), ("example foundation", "example tool")


def test_product_left_out_never_comes_back(one, install, run, publish, admin_client, show):  # noqa: F811
    row = install()
    run()
    url = f"/cves/products/{row.component_id}/"
    page = admin_client.get(url).content.decode()
    assert "Automatic" in page and 'name="shown"' in page
    data = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL, OTHER)}
    data["seen"] = "1.2.0"
    assert save(admin_client, url, data).status_code == 302
    assert chosen() == {"example / tool": True}
    assert str(Refusal.objects.get()) == "example foundation / example tool"
    entry = AuditEntry.objects.filter(action="NVD products chosen").get()
    assert entry.author_name == "alice"
    assert entry.details["left out"] == ["none", "example foundation / example tool"]
    run()
    assert set(found(row)) == {"CVE-2026-0010"} and choices.waiting() == {}
    # New data, then a new detector: still left out.
    publish(cve("CVE-2026-0053", **LATER, **author("< 1.4", "Example Tool", "Example Foundation")))
    run()
    row.component.detectors.create(type="docker", target="example/fork")
    run()
    assert chosen() == {"example / tool": True}
    assert "Left out by a person" in admin_client.get("/cves/products/").content.decode()


def test_product_left_out_is_signaled_for_a_new_version(one, install, run, admin_client, show):  # noqa: F811
    row = install("1.9.0")
    run()
    url = f"/cves/products/{row.component_id}/"
    data = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL, OTHER)}
    data["seen"] = ["1.9.0", "1.2.0"]
    save(admin_client, url, data)
    install("2.0.0", server="web-2")
    run()
    assert choices.waiting() == {}  # no CVE can concern it
    new = install("1.2.0", server="web-3")
    run()
    assert automatic.REFUSED in choices.waiting()[row.component_id]
    assert OTHER not in {(c.vendor, c.product) for c in Choice.objects.all()}
    assert "To decide" in show(new)[0]
    save(admin_client, url, data)  # the same decision, for this version too
    assert choices.waiting() == {}
    run()
    assert choices.waiting() == {}


def test_product_added_by_a_person_stays(one, install, run, publish, admin_client):  # noqa: F811
    publish(cve("CVE-2026-0022", **LATER, **nvd(cpe("suite", versionEndExcluding="9"))))
    row = install()
    run()
    suite = ("example", "suite")
    data = {"decision": "products", "product": boxes(TOOL, OTHER, suite)}
    save(admin_client, f"/cves/products/{row.component_id}/", data)
    run()
    assert chosen()["example / suite"] is False and "CVE-2026-0022" in found(row)
    Component.objects.update(name="renamed")
    run()
    assert chosen() == {"example / suite": False}


def test_what_was_not_displayed_is_not_left_out(one, install, run, admin_client):  # noqa: F811
    row = install()
    run()
    data = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL)}
    save(admin_client, f"/cves/products/{row.component_id}/", data)
    assert len(chosen()) == 2 and not Refusal.objects.exists()


def test_new_name_for_the_list_of_a_person(one, install, decide, run, publish, show):  # noqa: F811
    row = install("1.9.0")
    decide(row, TOOL)
    assert "None found" in show(row)[0]
    publish(cve("CVE-2026-0050", **LATER, **nvd(cpe(vendor="new", versionEndExcluding="9"))))
    run()
    assert "To decide" in show(row)[0] and "None found" not in show(row)[0]


def test_version_that_was_not_displayed_is_signaled(one, install, run, admin_client):  # noqa: F811
    row = install("1.9.0")
    run()
    data = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL, OTHER)}
    install("1.2.0", server="web-2")  # after the page was displayed
    save(admin_client, f"/cves/products/{row.component_id}/", {**data, "seen": "1.9.0"})
    run()
    assert automatic.REFUSED in choices.waiting()[row.component_id]
    entries = AuditEntry.objects.filter(action="NVD products chosen").count()
    save(admin_client, f"/cves/products/{row.component_id}/", {**data, "seen": ["1.9.0", "1.2.0"]})
    assert choices.waiting() == {}
    assert AuditEntry.objects.filter(action="NVD products chosen").count() == entries + 1


@pytest.mark.parametrize("names", [(), (("example", "suite"),)])
def test_list_of_a_person_is_never_changed(one, install, decide, run, publish, names):  # noqa: F811
    publish(cve("CVE-2026-0022", **LATER, **nvd(cpe("suite", versionEndExcluding="9"))))
    row = install()
    decide(row, *names)
    before = chosen()
    row.component.detectors.create(type="docker", target="example/fork")
    run()
    assert chosen() == before and not Decision.objects.get().is_automatic


def test_person_who_decides_during_the_evaluation(one, install, run, monkeypatch, admin):  # noqa: F811
    row = install()
    evaluate = automatic._evaluate

    def slow(*args):
        choices.decide(admin, row.component_id, set())
        evaluate(*args)

    monkeypatch.setattr(automatic, "_evaluate", slow)
    run()
    assert chosen() == {} and not Decision.objects.get().is_automatic


def test_select_all_is_only_about_what_a_person_decided(one, install, decide, admin_client):  # noqa: F811
    row = install()
    decide(row, TOOL)
    Component.objects.create(name="other")
    waiting = Component.objects.create(name="waiting")
    Decision.objects.create(component=waiting, is_automatic=True, decided_at=timezone.now())
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(choices, "waiting", lambda: {waiting.pk: "Several products."})
        page = admin_client.get("/cves/products/?select=all").content.decode()
    before, _, form = page.partition('<form method="post" action="/cves/products/automatic/"')
    form, _, after = form.partition("</form>")
    # Those that wait come first, apart, with nothing to select.
    assert "Waiting for a decision: 1" in before and f"/cves/products/{waiting.pk}/" in before
    assert "Select all" not in before and 'type="checkbox" name' not in before
    # The selection, its button and its rows are together, under their own title.
    assert before.index("Waiting for a decision") < before.index("Chosen by a person: 1")
    assert "Other components" not in before and "Select all" in form
    assert form.index("Return the selected ones to automatic") < form.index("<table")
    assert form.count('type="checkbox"') == form.count('role="rowheader"') == 1
    assert f'value="{row.component_id}" checked' in form
    assert ">other</th>" in after and "Select all" not in after


def test_a_choice_that_waits_too_can_be_returned(one, install, decide, admin_client):  # noqa: F811
    row = install()
    decide(row, TOOL)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(choices, "waiting", lambda: {row.component_id: "A new name."})
        page = admin_client.get("/cves/products/").content.decode()
    assert page.count("A new name.") == 2  # to decide, and among the choices of a person
    assert page.count(f'name="component" value="{row.component_id}"') == 1


def test_return_to_automatic(one, install, decide, run, admin_client):  # noqa: F811
    row = install()
    decide(row, TOOL, ("example", "tool"))
    assert chosen() == {"example / tool": False}
    opened = CheckedVersion.objects.get().results.get(cve="CVE-2026-0010").opened_at
    page = admin_client.get("/cves/products/?select=all").content.decode()
    assert f'name="component" value="{row.component_id}" checked' in page
    admin_client.post("/cves/products/automatic/", {"component": [row.component_id, "x", "9" * 30]})
    run()
    assert chosen() == {"example / tool": True, "example foundation / example tool": True}
    assert "chosen by a person" not in admin_client.get("/cves/products/").content.decode()
    # The CVE stayed open meanwhile.
    result = CheckedVersion.objects.get().results.get(cve="CVE-2026-0010")
    assert result.closed_at is None and result.opened_at == opened
    page = admin_client.post("/cves/products/automatic/", {}, follow=True).content.decode()
    assert "Select at least one" in page


# Products of endoflife.date


@pytest.fixture
def dates(db):
    for name in ("mysql", "python"):
        Product.objects.create(name=name, label=name.title(), confirmed_at=NOW)
    Import(generated_at=NOW, succeeded_at=NOW).save()


def matches():
    rows = ProductMatch.objects.select_related("component", "product")
    return {m.component.name: (m.product and m.product.name, m.is_automatic) for m in rows}


def test_certain_products_have_their_dates(dates):
    Component.objects.create(name="mysql_server", eol_hint="mysql")
    Component.objects.create(name="python3")
    Component.objects.create(name="unknown")
    eol.update()
    assert matches() == {"mysql_server": ("mysql", True), "python3": ("python", True)}
    entries = AuditEntry.objects.filter(action="EOL product chosen automatically")
    assert [entry.author for entry in entries] == [None, None]
    assert entries.get(object_name="python3").details["reason"] == "same name"
    eol.update()
    assert entries.count() == 2


def test_dates_follow_the_component_but_not_a_doubt_of_the_site(dates):
    component = Component.objects.create(name="python3")
    component.detectors.create(type="package", target="python3")
    eol.update()
    # The name says one product, and the package another one.
    packages = ["pkg:deb/debian/python3"]
    Product.objects.create(name="snake", label="Snake", identifiers=packages, confirmed_at=NOW)
    eol.update()
    assert matches() == {"python3": ("python", True)}
    Component.objects.filter(pk=component.pk).update(name="unknown")
    eol.update()
    assert matches() == {}


def test_decision_of_a_person_about_the_dates(dates, admin_client):
    component = Component.objects.create(name="python3")
    eol.update()
    url = f"/eol/components/{component.pk}/"
    assert "Chosen automatically" in admin_client.get(url).content.decode()
    save(admin_client, url, {"decision": "none"})
    eol.update()
    assert matches() == {"python3": (None, False)}
    assert f'name="manual" value="{component.pk}"' in admin_client.get("/eol/").content.decode()
    assert "python3" in admin_client.get("/eol/?show=manual").content.decode()
    admin_client.post("/eol/automatic/", {"manual": component.pk})
    assert matches() == {"python3": ("python", True)}
    assert "python3" not in admin_client.get("/eol/?show=manual").content.decode()


def test_nothing_is_chosen_before_the_first_import(db):
    Component.objects.create(name="python3")
    eol.update()
    assert matches() == {}


# Found by the reviews


def test_name_that_is_perhaps_the_same_product(imported, publish, install, run, show):  # noqa: F811
    """The author names one CVE as the NVD does, and has more CVEs under its own name."""
    foundation = ("Web HTTP Server", "Web Foundation")
    both = nvd(cpe("http_server", "web", versionEndExcluding="0.9")) | author("< 0.9", *foundation)
    alone = [cve(f"CVE-2026-003{i}", **author("< 0.9", *foundation)) for i in (1, 2, 3)]
    publish(cve("CVE-2026-0010", **both), *alone)
    row = install("1.2.0", name="http_server")
    run()
    assert chosen() == {"web / http_server": True} and "None found" in show(row)[0]
    # Named by the author only: the names of the product that is chosen do not change.
    publish(cve("CVE-2026-0011", **LATER, **author("< 1.4", *foundation)))
    run()
    page = show(row)[0]
    assert "None found" not in page and "To decide" in page
    assert "perhaps another name of web / http_server" in choices.waiting()[row.component_id]


def test_worker_that_is_late_never_shows_none_found(one, install, run, show):  # noqa: F811
    row = install("1.9.0")
    run()
    assert "None found" in show(row)[0]
    Component.objects.update(cve_names=[["example", "suite"]])
    assert "None found" not in show(row)[0] and "chosen again" in show(row)[0]
    run()
    assert not automatic.is_needed()


def test_version_that_comes_back(one, install, run, show):  # noqa: F811
    old = install("2.1", server="web-2")
    install("1.9.0")
    run()
    old.ended_at = old.last_seen
    old.save()
    run()
    old.ended_at = None
    old.save()
    assert automatic.is_needed() and "None found" not in show(old)[0]


def test_none_never_removes_what_was_not_displayed(one, install, run, admin_client):  # noqa: F811
    row = install()
    run()
    url = f"/cves/products/{row.component_id}/"
    page = save(admin_client, url, {"decision": "none"}, follow=True).content.decode()
    assert "changed meanwhile" in page
    assert chosen() and found(row) and Decision.objects.get().is_automatic
    shown = boxes(TOOL, ("example foundation", "example tool"))
    save(admin_client, url, {"decision": "none", "shown": shown})
    assert chosen() == {} and not Decision.objects.get().is_automatic


def test_agent_never_has_the_products_of_the_software(one, install, run, show):  # noqa: F811
    identifiers = ["cpe:2.3:a:example:tool"]
    Product.objects.create(name="tool", label="Tool", identifiers=identifiers, confirmed_at=NOW)
    row = install("1.9.0", name="tool-agent")
    run()
    assert not ProductMatch.objects.exists() and chosen() == {}
    assert "To decide" in show(row)[0] and "None found" not in show(row)[0]


def test_date_of_a_person_is_never_replaced(one, install, run, admin):  # noqa: F811
    row = install()
    lifecycle.enter_date(admin, row.component, "1.2", eol_date=date(2020, 1, 1))
    Product.objects.create(name="tool", label="Tool", confirmed_at=NOW)
    eol.update()
    assert not ProductMatch.objects.exists()
    lifecycle.remove_date(admin, row.component.manual_dates.get())
    eol.update()
    assert ProductMatch.objects.get().product.name == "tool"


def test_name_that_no_cve_uses_any_more(imported, publish, install, run, show):  # noqa: F811
    publish(cve("CVE-2026-0010", **nvd(cpe("typo", "tool", versionEndExcluding="1.4"))))
    fixed = nvd(cpe("example", "real_name", versionEndExcluding="1.4"))
    publish(cve("CVE-2026-0010", **LATER, **fixed))
    row = install()
    run()
    assert chosen() == {} and "None found" not in show(row)[0]


def test_unknown_vendor_is_never_certain(imported, publish, install, run):  # noqa: F811
    publish(cve("CVE-2026-0010", **author("< 1.4", "Tool", "n/a")))
    install()
    run()
    assert chosen() == {} and Name.objects.filter(product="tool").exists()


def test_detectors_changed_after_a_choice(one, install, run, admin):  # noqa: F811
    row = install()
    run()
    choices.decide(admin, row.component_id, {TOOL}, {TOOL, OTHER})
    row.component.detectors.create(type="package", target="tool-ng")
    run()
    assert "detectors changed" in choices.waiting()[row.component_id]


def test_homonym_left_out_is_not_signaled_again(one, install, run, publish, admin):  # noqa: F811
    row = install()
    run()
    publish(cve("CVE-2026-0050", **LATER, **nvd(cpe(vendor="new", versionEndExcluding="9"))))
    run()
    assert "new / tool" in choices.waiting()[row.component_id]
    choices.decide(admin, row.component_id, {TOOL, OTHER}, {TOOL, OTHER, ("new", "tool")})
    publish(cve("CVE-2026-0051", **LATER, **nvd(cpe(versionEndExcluding="1.1"))))
    run()
    assert choices.waiting() == {}


def test_new_name_beside_the_name_of_the_author(one, install, run, publish):  # noqa: F811
    row = install()
    run()
    names = [("Example Tool", "Example Foundation"), ("Example Tool", "Third")]
    rows = [author("< 1.4", *name)["affected"][0]["affectedData"][0] for name in names]
    publish(cve("CVE-2026-0053", **LATER, affected=[{"source": "x", "affectedData": rows}]))
    run()
    assert "third / example tool" not in chosen()  # never named with the first one
    assert "third / example tool (perhaps" in choices.waiting()[row.component_id]


def test_job_that_is_not_running_any_more_writes_nothing(one, install):  # noqa: F811
    install()
    job = Job.objects.create(type="nvd_compare", status="failed")
    with pytest.raises(Interrupted):
        automatic.run(job, float("inf"))
    assert not Decision.objects.exists()


def test_date_that_counts_is_kept(one, install):  # noqa: F811
    row = install()
    Product.objects.create(name="tool", label="Tool", confirmed_at=NOW)
    eol.update()
    ProductMatch.objects.update(basis="eoes")
    row.component.detectors.create(type="command", target="tool --version", pattern="(.+)")
    eol.update()
    match = ProductMatch.objects.get()
    assert match.basis == "eoes" and "tool --version" in match.key
