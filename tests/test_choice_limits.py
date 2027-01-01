"""What the page of the products did not say, or did not find: each case could hide a CVE."""

# ruff: noqa: F811
import re

import pytest

from audit.models import AuditEntry
from matching import choices, included
from matching.models import Decision, Listing, Name, Result

from .nvd_files import cve
from .test_matching import (  # noqa: F401
    TOOL,
    author,
    cpe,
    data,
    decide,
    install,
    nvd,
    publish,
    save,
    show,
)
from .test_nvd_import import clock, imported, site  # noqa: F401

pytestmark = pytest.mark.django_db
LATER = {"modified": "2026-12-27T11:00:00.000"}


def system(**bounds):
    """Software that the NVD describes as a system: a kernel, a hypervisor."""
    return cpe("hyper", **bounds) | {"criteria": "cpe:2.3:o:example:hyper:*:*:*:*:*:*:*:*"}


def test_the_other_name_of_a_system_is_found(imported, publish, install, show):
    """The NVD gives these CVEs to the system, and its author has another name for it."""
    both = author("< 2.0", "Virtual machines", "Acme") | nvd(system(versionEndExcluding="2.0"))
    publish(*(cve(f"CVE-2026-00{number}", **both) for number in range(60, 66)))
    row = install(name="hyper")
    # Not analyzed by the NVD yet: only the name of the author.
    publish(cve("CVE-2026-0070", **author("< 2.0", "Virtual machines", "Acme")))
    assert "CVE-2026-0070" in show(row)[1]


def boxes(*names):
    return [f"name:{Name.objects.get(vendor=v, product=p).pk}" for v, p in names]


def test_a_name_imported_during_the_decision_is_signaled(
    data, install, decide, publish, admin_client
):
    row = install()
    decide(row, TOOL)  # the list of a person
    url = f"/cves/products/{row.component_id}/"
    page = admin_client.get(url).content.decode()
    publish(cve("CVE-2026-0070", **author("< 1.4", "Tool", "Newcomer")))  # the page is still open
    hidden = dict(re.findall(r'<input type="hidden" name="(\w+)" value="(\w+)"', page))
    form = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL)}
    form |= {name: hidden[name] for name in ("detectors", "known")}
    assert admin_client.post(url, form).status_code == 302
    assert "newcomer / tool" in choices.waiting()[row.component_id]
    # Displayed, then left out: it is known now.
    assert "newcomer / tool" in admin_client.get(url).content.decode()
    form = {"decision": "products", "product": boxes(TOOL)}
    form["shown"] = boxes(TOOL, ("newcomer", "tool"))
    assert save(admin_client, url, form).status_code == 302
    assert choices.waiting() == {}


@pytest.mark.parametrize("known", ["", "x", "9" * 30, "-1"])
def test_a_wrong_number_never_hides_a_name(data, install, decide, publish, admin_client, known):
    """`known` comes from a form: it is never more than what exists."""
    row = install()
    decide(row, TOOL)  # the list of a person
    form = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL), "known": known}
    assert save(admin_client, f"/cves/products/{row.component_id}/", form).status_code == 302
    publish(cve("CVE-2026-0070", **author("< 1.4", "Tool", "Newcomer")))
    assert row.component_id in choices.waiting()


@pytest.mark.parametrize("is_automatic", [True, False])
def test_a_chosen_name_that_no_cve_uses_any_more_is_signaled(
    data,
    install,
    decide,
    publish,
    show,
    is_automatic,
):
    row = install()
    decide(row, TOOL)
    Decision.objects.update(is_automatic=is_automatic, evaluated="x")
    assert choices.waiting() == {}
    key = Name.objects.get(vendor="example", product="tool").pk
    used = Listing.objects.filter(names__contains=[key]).values_list("cve", flat=True)
    publish(*(cve(name, **LATER, **nvd(cpe("renamed"))) for name in used))
    assert not Listing.objects.filter(names__contains=[key]).exists()
    assert "example / tool" in choices.waiting()[row.component_id]
    assert "None found" not in show(row)[1]
    assert choices.unused(Decision.objects.all()) == {row.component_id: ["example / tool"]}


def test_a_vendor_is_unused_when_none_of_its_names_is(data, install, decide):
    row = install()
    decide(row, ("example", ""))
    assert choices.unused(Decision.objects.all()) == {}
    Listing.objects.all().delete()
    assert choices.unused(Decision.objects.all()) == {row.component_id: ["example / all products"]}


def test_a_search_that_is_cut_says_it_and_keeps_the_closest(data, install, admin_client):
    """The first 500 names in the order of the imports hid the right one."""
    row = install()
    now = Name.objects.first().created_at
    names = [("vendor", f"widget module {number}") for number in range(600)]
    Name.objects.bulk_create(
        Name(vendor=v, product=p, slug=p.replace(" ", ""), created_at=now)
        for v, p in [*names, ("maker", "widget")]
    )
    url = f"/cves/products/{row.component_id}/"
    page = admin_client.get(url, {"q": "widget"}).content.decode()
    assert "maker / widget" in page
    assert "601 products match: the 30 closest or most used are displayed." in page
    assert "products match" not in admin_client.get(url, {"q": "suite"}).content.decode()
    assert "products match" not in admin_client.get(url).content.decode()


def test_other_products_with_the_same_name_are_counted(data, install, admin_client):
    row = install()
    now = Name.objects.first().created_at
    Name.objects.bulk_create(
        Name(vendor=f"vendor {number}", product="tool", slug="tool", created_at=now)
        for number in range(40)
    )
    page = admin_client.get(f"/cves/products/{row.component_id}/").content.decode()
    shown = page.count(" / tool</label>")
    assert shown < 42
    assert f"{42 - shown} other products have the same name: search for it with a vendor." in page


def described(number, text, *names):
    words = [{"lang": "en", "value": text}]
    return cve(f"CVE-2026-00{number}", **nvd(*map(cpe, names)), descriptions=words)


def test_the_cves_left_out_by_the_words_are_counted(data, install, decide, publish, admin_client):
    """A wrong word would hide every CVE of this code, and nothing would show it."""
    row = install(name="suite")
    row.component.includes = [["example / tool", ["parser"]], ["example / library", []]]
    row.component.save()
    decide(row, ("example", "suite"))
    publish(
        described(70, "A fault in the parser.", "tool"),
        described(71, "A fault in the printer.", "tool"),
        described(72, "A fault in the scanner.", "tool"),
        described(73, "A fault in the scanner of both.", "tool", "suite"),  # found by itself
        described(74, "", "tool"),  # can be about anything: displayed
        described(75, "A fault.", "library"),  # no word: displayed
        described(76, "A fault in the scanner.", "other"),
        cve("CVE-2026-0077", status="Rejected"),
    )
    page = admin_client.get(f"/cves/products/{row.component_id}/").content.decode()
    number = 2 + 5  # those of `data`: "A fault." without the word
    found = re.search(r"(\d+) CVEs of example / tool contain none of these words: parser\.", page)
    assert found and int(found[1]) == number - 1
    assert "CVE-2026-0072, CVE-2026-0071, CVE-2026-0014." not in page  # of another vendor
    [(_, _, _, last)] = included.left_out(Decision.objects.get())
    assert last[:2] == ["CVE-2026-0072", "CVE-2026-0071"] and "CVE-2026-0073" not in last
    assert "of example / library contain" not in page


def test_the_same_products_confirmed_again_are_in_the_audit_log(
    data, install, decide, admin_client
):
    """Who said that the new detectors are still the same software?"""
    row = install()
    decide(row, TOOL)
    row.component.detectors.create(type="docker", target="example/fork")
    entries = AuditEntry.objects.filter(action="NVD products confirmed")
    assert not entries.exists()
    form = {"decision": "products", "product": boxes(TOOL), "shown": boxes(TOOL)}
    url = f"/cves/products/{row.component_id}/"
    assert save(admin_client, url, form).status_code == 302
    entry = entries.get()
    assert (entry.object_name, entry.details["products"]) == ("tool", "example / tool")
    assert "example/fork" in entry.details["new detectors"]
    save(admin_client, url, form)
    assert entries.count() == 2 and "new detectors" not in entries.first().details
    assert not entries.filter(author=None).exists()


def test_a_cve_that_another_part_finds_is_not_left_out(data, install, decide, publish):
    row = install(name="suite")
    row.component.includes = [["example / tool", ["parser"]], ["other / tool", ["printer"]]]
    row.component.save()
    decide(row, ("example", "suite"))
    both = [cpe("tool"), cpe("tool", "other")]
    texts = {71: "A fault in the printer.", 72: "A fault in the scanner."}
    for number, text in texts.items():
        words = [{"lang": "en", "value": text}]
        publish(cve(f"CVE-2026-00{number}", **nvd(*both), descriptions=words))
    assert found_of(row) >= {"CVE-2026-0071"}
    for _, _, _, last in included.left_out(Decision.objects.get()):
        assert last[0] == "CVE-2026-0072" and "CVE-2026-0071" not in last


def found_of(row):
    rows = Result.objects.filter(checked__component=row.component, closed_at=None)
    return set(rows.values_list("cve", flat=True))
