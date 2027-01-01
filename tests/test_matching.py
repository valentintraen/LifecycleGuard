"""Products chosen by a person, comparison by the worker, and what is displayed."""

import re
from datetime import timedelta
from importlib import import_module

import pytest
from django.apps import apps
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from audit.models import AuditEntry
from catalog.models import Component, Detector
from dashboards import export
from dashboards.fleet import Fleet
from inventory.models import Server
from jobs.models import Job
from jobs.services import call_all
from lifecycle.models import Product, ProductMatch
from matching import choices, compare, index, verdict
from matching.installed import open_rows, versions_by_component
from matching.models import CheckedVersion, Choice, Decision, Index, Listing, Name, Result
from matching.names import described_as_of
from nvd import feed
from nvd import services as nvd_services
from nvd.feed import REJECTED
from nvd.models import File, State, Vulnerability

from .nvd_files import cve
from .test_nvd_import import clock, imported, site, update, work  # noqa: F401

pytestmark = pytest.mark.django_db
TOOL = ("example", "tool")


def cpe(product="tool", vendor="example", **bounds):
    criteria = f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"
    return {"vulnerable": True, "criteria": criteria} | bounds


def nvd(*matches):
    return {"configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}]}


def author(version, product="Tool", vendor="Example"):
    row = {"version": version, "status": "affected"}
    data = [{"vendor": vendor, "product": product, "versions": [row]}]
    return {"affected": [{"source": "x", "affectedData": data}]}


@pytest.fixture
def publish(site, clock):  # noqa: F811
    """Change the file of the updates, and import it."""

    def do(*cves):
        clock.now += timedelta(minutes=1)
        site.publish("modified", *cves, at=f"2026-12-27T07:{len(site.asked):02}:00-05:00")
        assert update()[0] == "done"
        call_all([compare.request])
        work()

    return do


@pytest.fixture
def data(imported, publish):  # noqa: F811
    publish(
        cve("CVE-2026-0010", **nvd(cpe(versionEndExcluding="1.4"))),
        cve("CVE-2026-0011", **author("< 1.4")),
        cve("CVE-2026-0012", **author("some versions")),
        cve("CVE-2026-0013", **nvd(cpe(versionEndExcluding="1.0"))),
        cve("CVE-2026-0014", **nvd(cpe(vendor="other", versionEndExcluding="9"))),
        cve("CVE-2025-0015", **nvd(cpe("suite", versionEndExcluding="9"))),
    )
    return imported


@pytest.fixture
def install(clock):  # noqa: F811
    def do(version="1.2.0", name="tool", server="web-1", origin="docker", release="", **fields):
        component, is_new = Component.objects.get_or_create(name=name)
        if is_new:
            component.detectors.create(type="docker", target=f"example/{name}")
        server, _ = Server.objects.get_or_create(
            name=server, address="192.0.2.1", defaults={"release": release}
        )
        dates = {"first_seen": clock.now, "last_seen": clock.now}
        return server.installations.create(
            component=component,
            origin=origin,
            name="example/tool",
            version=version,
            full_version=version,
            **dates,
            **fields,
        )

    return do


@pytest.fixture
def decide(admin, clock):  # noqa: F811
    def do(row, *names):
        clock.now += timedelta(minutes=1)
        choices.decide(admin, row.component_id, None if names == (None,) else set(names))
        call_all([compare.request])
        work()

    return do


@pytest.fixture
def show(client, admin):
    def do(row):
        client.force_login(admin)
        server = client.get(f"/servers/{row.server_id}/").content.decode()
        return server, client.get(f"/installations/{row.pk}/cves/").content.decode()

    return do


def found(row):
    results = Result.objects.filter(checked__component=row.component_id, closed_at=None)
    return dict(results.order_by("cve").values_list("cve", "kind"))


EXPECTED = {
    "CVE-2026-0010": "affected",
    "CVE-2026-0011": "author",
    "CVE-2026-0012": "review",
}


def test_nothing_is_compared_without_a_certain_product(data, install, show):
    row = install()
    assert "The products are being chosen" in show(row)[0]
    call_all([compare.request])
    work()
    assert not CheckedVersion.objects.exists() and not Choice.objects.exists()
    page, detail = show(row)
    assert "Not checked" in page and "To decide" in page and "Several products have" in page
    assert "None found" not in page + detail
    assert "Choose the products" in detail


def test_results_of_the_confirmed_product(data, install, decide, show):
    row = install()
    decide(row, TOOL)
    assert found(row) == EXPECTED
    page, detail = show(row)
    assert "1 affect" in page and "1 according to its author" in page and "1 to review" in page
    for text in ("CVE-2026-0010", "example / tool", "&lt; 1.4", "Not scored", "could not be"):
        assert text in detail
    assert "CVE-2026-0014" not in detail  # the same name, from another vendor
    entry = AuditEntry.objects.get(action="NVD products chosen")
    assert entry.details == {"products": ["not decided", "example / tool"]}


def test_nothing_found_names_the_product_and_what_is_missing(data, install, decide, show):
    row = install("1.9.0")
    Vulnerability.objects.filter(cve="CVE-2026-0012").delete()
    Listing.objects.filter(cve="CVE-2026-0012").delete()
    decide(row, TOOL)
    page, _ = show(row)
    assert found(row) == {}
    assert "None found for example / tool" in page
    # The six CVEs of the yearly files, and the one of the first update, name no product.
    assert f"{index.unlinked()} CVEs name no product" in page and index.unlinked() == 7


def empty(install, decide):
    row = install("1.9.0")
    Listing.objects.filter(cve="CVE-2026-0012").delete()
    decide(row, TOOL)
    return row


def test_old_or_incomplete_data_never_says_that_nothing_was_found(
    data,
    install,
    decide,
    show,
    clock,  # noqa: F811
):
    row = empty(install, decide)
    assert "None found" in show(row)[0]
    now = clock.now
    clock.now = now + timedelta(days=2)
    assert "more than a day old" in show(row)[0] and "None found" in show(row)[0]
    clock.now = now + timedelta(days=31)
    assert "Not checked" in show(row)[0] and "more than 30 days old" in show(row)[0]
    File.objects.filter(name="2025").update(imported_at=None)
    assert "Not checked" in show(row)[0] and "more than 30 days old" in show(row)[0]
    clock.now = now
    for page in show(row):
        assert "Years missing from the data: 2025" in page and "None found" not in page
        # It was compared with the other years.
        assert "Not complete" in page and "Nothing was found in what was compared." in page
        assert "Not checked" not in page and "Choose the products" not in page


def test_a_version_that_was_compared_is_not_complete_everywhere(
    data,
    install,
    decide,
    admin_client,
):
    row = empty(install, decide)
    File.objects.filter(name="2025").update(imported_at=None)
    for url in ("/software/", f"/software/{row.component_id}/"):
        page = admin_client.get(url).content.decode()
        assert "Not complete" in page and "Nothing was found in what was compared." in page, url
        assert "<strong>Not checked</strong>" not in page and "No open CVE found" not in page, url
    [entry] = Fleet().checked
    assert entry.is_compared and entry.is_unchecked and entry.reasons
    [version] = Fleet().checked_versions
    assert version.is_compared and not version.found
    line = export._cves(version, False)
    assert line[0] == "Unknown" and not line[-2]  # never 0, nor "Not checked"


@pytest.mark.parametrize(
    "change",
    [
        lambda: Index.objects.update(serial=1000),
        lambda: Index.objects.update(is_complete=False),
        lambda: CheckedVersion.objects.update(rules=0),
        lambda: Decision.objects.update(decided_at="2026-01-01T00:00Z"),
    ],
)
def test_result_that_is_not_up_to_date_never_says_that_nothing_was_found(
    data, install, decide, show, change
):
    row = empty(install, decide)
    change()
    page = show(row)[0]
    assert "Not checked" in page and "will be compared again" in page


def test_change_of_the_detectors_asks_for_a_new_decision(data, install, decide, show, admin_client):
    row = empty(install, decide)
    Detector.objects.create(component=row.component, type="docker", target="example/fork")
    assert choices.waiting() == {row.component_id: "The detectors changed since the decision"}
    assert "must be confirmed again" in show(row)[0] and "None found" not in show(row)[0]
    decide(row, TOOL)
    assert choices.waiting() == {} and "None found" in show(row)[0]


def test_no_product_applies(data, install, decide, show):
    row = install()
    decide(row, TOOL)
    decide(row)
    assert found(row) == {} and choices.waiting() == {}
    page, detail = show(row)
    assert "No product of the NVD applies" in page and "None found" not in page
    decide(row, None)
    assert "To decide" in show(row)[0]
    [why] = choices.waiting().values()
    assert why == "Several products have this name: example / tool, other / tool."


# Updates


def test_only_the_changed_cves_are_compared_again(data, install, decide, publish, monkeypatch):
    row = install()
    decide(row, TOOL)
    read = []
    assess = verdict.assess
    monkeypatch.setattr(compare, "assess", lambda *args: read.append(1) or assess(*args))
    changed = {"modified": "2026-12-27T11:30:00.000"}
    publish(
        cve("CVE-2026-0010", **changed, **nvd(cpe(versionEndExcluding="1.2.0"))),
        cve("CVE-2026-0020", **changed, **nvd(cpe(versionEndExcluding="2"))),
        cve("CVE-2026-0021", **changed, **nvd(cpe("suite", versionEndExcluding="2"))),
    )
    assert len(read) == 2
    expected = EXPECTED | {"CVE-2026-0020": "affected"}
    del expected["CVE-2026-0010"]
    assert found(row) == expected
    closed = Result.objects.get(cve="CVE-2026-0010")
    assert closed.closed_at and "not affected" in closed.closing_reason


def test_rejected_cve_closes_its_result_with_the_reason(data, install, decide, publish, show):
    row = install()
    decide(row, TOOL)
    reason = [{"lang": "en", "value": "Rejected reason: <b>not</b> a fault."}]
    publish(
        cve(
            "CVE-2026-0010",
            status="Rejected",
            modified="2026-12-27T11:30:00.000",
            descriptions=reason,
        )
    )
    assert "CVE-2026-0010" not in found(row)
    detail = show(row)[1]
    assert "Closed: 1" in detail
    assert "Rejected by the NVD: Rejected reason: &lt;b&gt;not&lt;/b&gt; a fault." in detail
    # It is valid again: a new result opens, and the former one stays closed.
    publish(
        cve(
            "CVE-2026-0010",
            modified="2026-12-27T11:40:00.000",
            **nvd(cpe(versionEndExcluding="1.4")),
        )
    )
    assert found(row) == EXPECTED
    assert Result.objects.filter(cve="CVE-2026-0010").count() == 2


def test_product_removed_from_a_cve(data, install, decide, publish):
    row = install()
    decide(row, TOOL)
    changed = {"modified": "2026-12-27T11:30:00.000"}
    publish(cve("CVE-2026-0010", **changed, **nvd(cpe("suite"))))
    assert "CVE-2026-0010" not in found(row)


def test_content_that_becomes_unreadable_is_to_review(data, install, decide, publish, monkeypatch):
    monkeypatch.setattr(feed, "MAX_UNREADABLE", 1)
    row = install()
    decide(row, TOOL)
    broken = {"configurations": [{"nodes": [{"cpeMatch": "x"}]}]}
    publish(cve("CVE-2026-0010", modified="2026-12-27T11:30:00.000", **broken))
    assert found(row)["CVE-2026-0010"] == "review"
    # It keeps its names: a version that is compared for the first time finds it too.
    new = install("1.3.1", server="web-2")
    call_all([compare.request])
    work()
    assert found(new)["CVE-2026-0010"] == "review"
    listing = Listing.objects.get(cve="CVE-2026-0010")
    assert (listing.is_unreadable, listing.is_unlinked, len(listing.names)) == (True, False, 1)
    # Readable again: nothing is left of it.
    publish(
        cve("CVE-2026-0010", modified="2026-12-27T11:40:00.000", **nvd(cpe("suite"))),
    )
    assert "CVE-2026-0010" not in found(row) and "CVE-2026-0010" not in found(new)
    listing = Listing.objects.get(cve="CVE-2026-0010")
    assert not listing.is_unreadable and index.unreadable() == 0


BROKEN = {"configurations": [{"nodes": [{"cpeMatch": "x"}]}]}


@pytest.mark.parametrize("version", ["1.9.0", "1.2.0"])
def test_unreadable_cve_without_known_name_is_unknown(
    data, install, decide, publish, show, monkeypatch, version
):
    """It can concern any component: "none found" would be a guess."""
    monkeypatch.setattr(feed, "MAX_UNREADABLE", 1)
    row = install(version)
    decide(row, TOOL)
    unlinked = index.unlinked()
    publish(cve("CVE-2026-0030", modified="2026-12-27T11:30:00.000", **BROKEN))
    page, detail = show(row)
    assert "1 CVE of the NVD could not be read, and can concern this component" in page
    assert "None found" not in page + detail
    assert index.unlinked() == unlinked  # it is not known if it names a product
    rejected = {"status": "Rejected", "modified": "2026-12-27T11:40:00.000"}
    publish(cve("CVE-2026-0030", **rejected, **BROKEN))
    assert index.unreadable() == 0 and "could not be read" not in show(row)[0]


def test_nothing_else_found_beside_an_unreadable_cve(
    data, install, decide, publish, show, monkeypatch
):
    row = empty(install, decide)
    assert "None found" in show(row)[0]
    monkeypatch.setattr(feed, "MAX_UNREADABLE", 1)
    publish(cve("CVE-2026-0030", modified="2026-12-27T11:30:00.000", **BROKEN))
    page = show(row)[0]
    assert found(row) == {} and "None found" not in page
    assert "<strong>Unknown</strong>: 1 CVE of the NVD could not be read" in page


def test_page_of_the_products_opens_with_malformed_cpes(
    data, install, decide, publish, client, admin
):
    changed = {"modified": "2026-12-27T11:30:00.000"}
    nameless = {"vendor": "n/a", "product": "n/a", "cpes": ["cpe:2.3:a:x"], "versions": []}
    own = {"vendor": "Example", "product": "Tool", "versions": []}
    affected = {"affected": [{"source": "x", "affectedData": [own, nameless]}]}
    cut = {"vulnerable": True, "criteria": "cpe:2.3:a:example:tool:1.0"}
    publish(
        cve("CVE-2026-0041", **changed, **nvd(cut)), cve("CVE-2026-0042", **changed, **affected)
    )
    row = install()
    client.force_login(admin)
    for _ in range(2):
        page = client.get(f"/cves/products/{row.component_id}/")
        assert page.status_code == 200 and "example / tool" in page.content.decode()
        decide(row, TOOL)
    assert found(row)["CVE-2026-0041"] == "review"


def test_lost_name_is_never_none_found(data, install, decide, publish, show):
    """The confirmed name is only in a CPE that cannot be read."""
    row = empty(install, decide)
    item = {"vendor": "Example Corp", "product": "Tool Server", "cpes": ["cpe:2.3:a:example"]}
    item["versions"] = [{"version": "1.0", "lessThan": "99", "status": "affected"}]
    affected = {"affected": [{"source": "x", "affectedData": [item]}]}
    publish(cve("CVE-2026-0043", modified="2026-12-27T11:30:00.000", **affected))
    assert found(row) == {} and "None found" not in show(row)[0]


def test_content_with_another_structure_is_unreadable(data):
    row = Vulnerability.objects.get(cve="CVE-2026-0010")
    row.content = {"configurations": 3}
    index.add([row])
    assert Listing.objects.get(cve=row.cve).is_unreadable


@pytest.mark.parametrize("criteria", ["cpe:2.3:a:example:other", "cpe:2.3:a:x", "cpe:2.3:"])
def test_malformed_cpe_of_an_author_loses_no_name(data, install, decide, publish, criteria):
    row = install()
    decide(row, TOOL)
    item = {"vendor": "Example", "product": "Tool", "cpes": [criteria]}
    item["versions"] = [{"version": "1.0", "lessThan": "9", "status": "affected"}]
    changed = {"modified": "2026-12-27T11:30:00.000"}
    affected = {"affected": [{"source": "x", "affectedData": [item]}]}
    publish(
        cve("CVE-2026-0031", **changed, **nvd(cpe(versionEndExcluding="3")), **affected),
        cve("CVE-2026-0032", **changed, **affected),
    )
    assert found(row)["CVE-2026-0031"] == "affected"
    assert found(row)["CVE-2026-0032"] == "author"


def test_failed_import_closes_nothing(data, install, decide, site):  # noqa: F811
    row = install()
    decide(row, TOOL)
    site.publish("modified", cve("CVE-2026-0010"), at="2026-12-27T08:00:00-05:00", total=9)
    assert update()[0] == "failed"
    call_all([compare.request])
    work()
    assert found(row) == EXPECTED


def test_change_of_the_products(data, install, decide):
    row = install()
    decide(row, TOOL)
    decide(row, ("example", "suite"))
    assert found(row) == {"CVE-2025-0015": "affected"}
    closed = Result.objects.get(cve="CVE-2026-0010")
    assert closed.closing_reason == "The products of the component changed."


def test_new_rules_compare_everything_again(data, install, decide):
    row = install()
    decide(row, TOOL)
    CheckedVersion.objects.update(rules=0)
    Result.objects.filter(cve="CVE-2026-0010").delete()
    call_all([compare.request])
    work()
    assert found(row) == EXPECTED


def test_new_version_is_compared_and_unchanged_ones_request_nothing(data, install, decide):
    row = install()
    decide(row, TOOL)
    install("1.2.0", server="web-2")
    call_all([compare.request])
    assert not Job.objects.filter(status="queued").exists()  # the same version
    install("1.4.0", server="web-3")
    call_all([compare.request])
    work()
    assert CheckedVersion.objects.count() == 2


def test_change_saved_during_the_comparison_is_compared_later(data, install, decide, monkeypatch):
    row = install()
    decide(row, TOOL)
    CheckedVersion.objects.update(rules=0)
    write = compare._write

    def meanwhile(*args):
        write(*args)
        Index.objects.update(serial=1000)

    monkeypatch.setattr(compare, "_write", meanwhile)
    job = Job.objects.create(type=Job.Type.NVD_COMPARE, status="running")
    compare.run(job)
    monkeypatch.setattr(compare, "_write", write)
    assert next(compare._pending(), None)


def test_no_comparison_during_a_complete_import(data, install, admin):
    install()
    State.objects.update(is_active=True)
    Index.objects.update(is_complete=False)
    compare.request()
    assert not Job.objects.filter(type=Job.Type.NVD_COMPARE, status="queued").exists()


def test_index_is_built_from_the_cves_already_saved(data, install, decide, monkeypatch):
    """After the update of an installation: nothing is downloaded again."""
    expected = {row.cve: (len(row.names), row.is_unlinked) for row in Listing.objects.all()}
    Listing.objects.all().delete()
    Name.objects.all().delete()
    Index.objects.all().delete()
    data.asked.clear()
    monkeypatch.setattr(index, "BATCH", 2)
    assert not index.build(nvd_services.lock, seconds=-1) and not index.is_complete()
    row = install()
    decide(row, TOOL)
    assert index.is_complete() and data.asked == [] and found(row) == EXPECTED
    assert {row.cve: (len(row.names), row.is_unlinked) for row in Listing.objects.all()} == expected


# Versions and origins


def test_incomplete_tag_of_an_image(data, install, decide, show):
    row = install("1.4")
    Listing.objects.filter(cve="CVE-2026-0012").delete()
    decide(row, TOOL)
    assert found(row) == {}
    row = install("1", server="web-2")
    call_all([compare.request])
    work()
    assert found(row)["CVE-2026-0010"] == "review"
    assert "Only a part of the versions named 1 is affected" in show(row)[1]


@pytest.mark.parametrize(
    ("fields", "is_uncertain"),
    [
        ({"origin": "package", "provider": ""}, True),  # no known repository
        ({"origin": "package", "provider": "", "repository": "Fedora Project"}, True),  # EPEL
        ({"origin": "package", "provider": "", "repository": "Debian Backports"}, True),
        ({"origin": "command"}, True),
        ({"origin": "package", "provider": "other", "repository": "Example"}, False),
        ({"origin": "docker"}, False),
    ],
)
def test_uncertain_supplier_may_have_ported_the_fix(
    data, install, decide, show, fields, is_uncertain
):
    row = install(release="rhel:9", **fields)
    decide(row, TOOL)
    assert found(row) == EXPECTED  # nothing is hidden
    page, detail = show(row)
    assert ("may have ported the fixes" in page) == is_uncertain
    assert ("Fixes may have been ported" in detail) == is_uncertain
    assert "1 affect" in page and "CVE-2026-0010" in detail


def test_package_of_the_distribution_is_never_compared_with_the_nvd(data, install, decide, show):
    row = install(origin="package", provider="distribution", release="debian:13")
    decide(row, TOOL)
    assert not CheckedVersion.objects.exists() and choices.waiting() == {}
    assert "1 affect" not in show(row)[0]


def test_system_itself(data, install, decide, show):
    row = install("13", name="debian", origin="command", release="debian:13")
    product = Product.objects.create(
        name="debian", label="Debian", confirmed_at="2026-01-01T00:00Z"
    )
    ProductMatch.objects.create(component=row.component, product=product)
    assert choices.waiting() == {}
    assert "its packages are checked one by one" in show(row)[0]


def test_version_that_is_not_one(data, install, decide, show):
    row = install("latest")
    decide(row, TOOL)
    assert "The version cannot be compared" in show(row)[0]
    assert "None found" not in show(row)[0]


# Choice of the products


@pytest.fixture
def modules(imported, publish):  # noqa: F811
    publish(
        cve("CVE-2026-0030", **author("< 1.4", "net/http", "Lang standard library")),
        cve("CVE-2026-0031", **author("< 1.4", "crypto/tls", "Lang standard library")),
        cve(
            "CVE-2026-0032",
            **nvd(cpe("lang", "lang", versionEndExcluding="1.4")),
            **author("< 1.4", "net/url", "Lang standard library"),
        ),
        cve("CVE-2026-0033", **nvd(cpe("lang", "homonym", versionEndExcluding="1.4"))),
        cve("CVE-2026-0034", **nvd(cpe("http_server", "example", versionEndExcluding="9.4"))),
    )


def options(component):
    component = Component.objects.get(pk=component.pk)
    return {row.label: row for row in choices.candidates(component)}


def test_suggestions(modules, install):
    row = install(name="lang")
    found = options(row.component)
    assert "lang / lang" in found and "homonym / lang" in found
    assert found["lang / lang"].reasons == ["same name"]
    assert found["lang / lang"].examples == [("CVE-2026-0032", "< 1.4")]
    # The names of the author, found through the CVEs that the NVD describes.
    assert found["lang standard library / net/url"].reasons == ["used in the same CVEs"]
    vendor = found["lang standard library / all products"]
    assert vendor.products == ["crypto/tls", "net/http", "net/url"] and vendor.number == 3
    assert not any(item.is_chosen for item in found.values())


def test_every_product_of_a_vendor_is_not_suggested_beside_the_right_one(data, publish, install):
    publish(
        cve("CVE-2026-0030", **author("< 1.4", "tool", "Tool Foundation")),
        cve("CVE-2026-0031", **author("< 1.4", "unrelated", "Tool Foundation")),
        cve("CVE-2026-0032", **author("< 1.4", "toolbox_shell", "Example")),
    )
    row = install()
    assert "tool foundation / all products" not in options(row.component)
    found = choices.candidates(row.component, "foundation")
    assert "tool foundation / all products" in [item.label for item in found]
    similar = options(install(name="toolbox").component)["example / toolbox_shell"]
    assert similar.reasons == ["name that starts alike"]


def test_every_product_of_a_vendor(modules, install, decide, publish):
    row = install(name="lang")
    decide(row, ("lang standard library", ""))
    assert set(found(row)) == {"CVE-2026-0030", "CVE-2026-0031", "CVE-2026-0032"}
    changed = {"modified": "2026-12-27T11:30:00.000"}
    publish(cve("CVE-2026-0040", **changed, **author("< 1.4", "new", "Lang standard library")))
    assert "CVE-2026-0040" in found(row)
    assert choices.waiting() == {}


def test_identifier_of_endoflife_finds_another_name(modules, install):
    row = install(name="web")
    identifiers = ["cpe:2.3:a:example:http_server", "cpe:/a:x", "pkg:deb/debian/web"]
    product = Product.objects.create(
        name="web-server", label="Web", identifiers=identifiers, confirmed_at="2026-01-01T00:00Z"
    )
    assert "suggested product" in options(row.component)["example / http_server"].reasons[0]
    ProductMatch.objects.create(component=row.component, product=product)
    [reason] = options(row.component)["example / http_server"].reasons
    assert reason == "identifier of Web, the chosen product of endoflife.date"


def test_versions_that_do_not_look_like_the_installed_one(modules, install, admin_client):
    row = install("7.0.1", name="lang")
    assert options(row.component)["lang / lang"].is_different
    page = admin_client.get(f"/cves/products/{row.component_id}/").content.decode()
    assert "These versions do not look like the installed one." in page


@pytest.mark.parametrize(
    "concerned",
    [
        nvd(cpe(versionEndExcluding="7.4")),  # no lower limit
        nvd(cpe(versionStartIncluding="5.0", versionEndExcluding="5.4")),
        author("some versions"),  # to review
    ],
)
def test_product_is_not_different_when_a_cve_can_concern_the_version(
    imported,  # noqa: F811
    publish,
    install,
    admin_client,
    concerned,
):
    """Left out by "Select all", its CVE would be hidden. The recent CVEs are not enough."""
    recent = nvd(cpe(versionStartIncluding="7.0", versionEndExcluding="7.4"))
    others = [cve(f"CVE-2026-{number:04}", **recent) for number in range(100, 151)]
    row = install("5.2.0")
    publish(*others)
    assert options(row.component)["example / tool"].is_different
    publish(cve("CVE-2025-0010", **concerned))
    assert not options(row.component)["example / tool"].is_different
    page = admin_client.post(f"/cves/products/{row.component_id}/", {"select": "all"})
    key = Name.objects.get(vendor="example", product="tool").pk
    assert f'value="name:{key}" checked' in page.content.decode()


def test_rejected_cve_does_not_concern_the_version(imported, publish, install):  # noqa: F811
    row = install("5.2.0")
    publish(
        cve("CVE-2026-0010", **nvd(cpe(versionStartIncluding="7.0", versionEndExcluding="7.4"))),
        cve("CVE-2026-0011", **nvd(cpe(versionEndExcluding="7.4"))),
    )
    assert not options(row.component)["example / tool"].is_different
    Vulnerability.objects.filter(cve="CVE-2026-0011").update(status=REJECTED)
    assert options(row.component)["example / tool"].is_different


def test_new_vendor_with_the_same_name_is_signaled(data, install, decide, publish, show):
    row = install()
    decide(row, TOOL)
    assert choices.waiting() == {}
    changed = {"modified": "2026-12-27T11:30:00.000"}
    publish(cve("CVE-2026-0050", **changed, **nvd(cpe(vendor="new", versionEndExcluding="9"))))
    assert "new / tool" in choices.waiting()[row.component_id]
    assert "CVE-2026-0050" not in found(row)  # never added alone


def test_page_of_the_products(data, install, client, make_user):
    row = install()
    call_all([compare.request])
    work()
    client.force_login(make_user("mona", "admin"))
    assert "products are not certain for the CVEs: 1" in client.get("/").content.decode()
    page = client.get("/cves/products/").content.decode()
    assert "Waiting for a decision: 1" in page
    url = f"/cves/products/{row.component_id}/"
    page = client.get(url).content.decode()
    name = Name.objects.get(vendor="example", product="tool")
    assert (
        f'value="name:{name.pk}"' in page
        and " checked>" not in page.split("Search<")[1].split("<tbody")[1]
    )

    for wrong in ([], ["name:999999"], ["x"], ["name:" + "9" * 30], [f"{name.pk}"]):
        assert save(client, url, {"decision": "products", "product": wrong}).status_code == 200
    assert not Choice.objects.exists()
    assert save(client, url, {"decision": "products", "product": f"name:{name.pk}"}).url
    assert str(Choice.objects.get()) == "example / tool"
    page = client.get(url).content.decode()
    assert f'value="name:{name.pk}" checked' in page
    assert save(client, url, {"decision": "automatic"}).url
    assert Decision.objects.get().is_pending
    assert "are not certain" not in client.get("/").content.decode()  # the worker does it first


def test_boxes_are_never_ignored(data, install, admin_client):
    row = install()
    url = f"/cves/products/{row.component_id}/"
    assert admin_client.get(url).context["form"]["decision"].value() == "products"
    names = Name.objects.filter(vendor__in=["example", "other"], product="tool").order_by("vendor")
    first, second = (f"name:{name.pk}" for name in names)
    for decision in ("automatic", "none"):  # "none" would hide the CVEs of the products
        page = save(admin_client, url, {"decision": decision, "product": first})
        assert "Products are selected" in page.content.decode()
        assert f'value="{first}" checked' in page.content.decode()
    page = save(admin_client, url, {"decision": "automatic", "product": "name:999999"})
    assert "Products are selected" in page.content.decode()
    assert not Decision.objects.exists()

    # The products already saved come back checked: they do not prevent another decision.
    save(admin_client, url, {"decision": "products", "product": first})
    added = {"decision": "automatic", "product": [first, second]}
    assert save(admin_client, url, added).status_code == 200
    assert not Decision.objects.get().is_automatic
    page = save(admin_client, url, {"decision": "automatic", "product": first}, follow=True)
    assert Decision.objects.get().is_pending
    content = page.content.decode()
    assert "Choice saved" not in content and "will be chosen again" in content
    save(admin_client, url, {"decision": "products", "product": first})
    data = {"decision": "none", "product": first, "shown": first}
    page = save(admin_client, url, data, follow=True)
    assert "Choice saved" in page.content.decode() and not Choice.objects.exists()
    assert admin_client.get(url).context["form"]["decision"].value() == "none"


def test_search(data, install, admin_client):
    row = install()
    url = f"/cves/products/{row.component_id}/"
    assert "example / suite" not in admin_client.get(url).content.decode()
    page = admin_client.get(url, {"q": "Suite example"}).content.decode()
    assert "example / suite" in page and "found by the search" in page
    assert admin_client.get(url, {"q": "%' OR 1=1 --"}).status_code == 200
    assert "at most 100" in admin_client.get(url, {"q": "x" * 200}).content.decode()


def test_viewer_is_not_asked_to_decide(data, install, client, make_user):
    row = install()
    client.force_login(make_user("vera", "viewer"))
    assert "are not certain" not in client.get("/").content.decode()
    page = client.get(f"/installations/{row.pk}/cves/").content.decode()
    assert "Not checked" in page and "Choose the products" not in page
    call_all([compare.request])
    work()
    page = client.get(f"/servers/{row.server_id}/").content.decode()
    assert "To decide" in page and "/cves/products/" not in page


def test_hostile_names_are_only_text(imported, publish, install, decide, show):  # noqa: F811
    name = "<script>'; DROP TABLE x --"
    publish(cve("CVE-2026-0060", **author("< 9 <b>", "Tool", name)))
    publish(cve("CVE-2026-0060", modified="2026-12-27T11:30:00.000", **author("< 9", "Tool", name)))
    row = install()
    decide(row, (name.lower(), "tool"))
    page, detail = show(row)
    assert found(row) == {"CVE-2026-0060": "author"}
    assert "<script>" not in page + detail and "&lt;script&gt;" in detail


def test_exploited_and_scores(imported, publish, install, decide, show):  # noqa: F811
    metric = {
        "source": "security@example.com",
        "type": "Secondary",
        "cvssData": {"version": "3.1", "baseScore": 9.8, "vectorString": "x"},
    }
    publish(
        cve(
            "CVE-2026-0070",
            **nvd(cpe(versionEndExcluding="9")),
            **{"metrics": {"cvssMetricV31": [metric]}, "cisaExploitAdd": "2026-01-01"},
        )
    )
    row = install()
    decide(row, TOOL)
    detail = show(row)[1]
    assert "Known to be exploited" in detail
    assert "9.8" in detail and "security@example.com" in detail


def test_names_lost_by_a_former_version_are_found_after_the_update(data, install, decide):
    row = install()
    decide(row, TOOL)
    # As a former version saved it.
    Listing.objects.filter(cve="CVE-2026-0010").update(names=[], is_unlinked=True)
    Result.objects.filter(cve="CVE-2026-0010").delete()
    CheckedVersion.objects.update(rules=verdict.RULES)
    module = import_module("matching.migrations.0003_list_again")
    module.list_again(apps, None)
    assert not index.is_complete()
    data.asked.clear()
    call_all([compare.request])
    work()
    assert index.is_complete() and found(row) == EXPECTED and data.asked == []


def described(number, nvd_names, author_name, first=100):
    """CVEs that the author gives to one name, and the NVD to others."""
    vendor, product = author_name
    matches = [cpe(name, vendor=owner, versionEndExcluding="1.0") for owner, name in nvd_names]
    return [
        cve(f"CVE-2026-0{first + row}", **nvd(*matches), **author("< 1.0", product, vendor))
        for row in range(number)
    ]


def install_tool(install):
    """`other / tool` exists too: the catalog says which one it is."""
    row = install()
    Component.objects.update(cve_names=[TOOL])
    return row


def chosen_and_doubts(row):
    decision = Decision.objects.get(component=row.component)
    pairs = {(item.vendor, item.product) for item in decision.choices.all()}
    return pairs, {tuple(item[:2]) for item in decision.doubts}


PROJECT = ("example project", "engine")


def test_the_name_that_only_the_authors_use_is_the_same_product(data, publish, install, show):
    """`python software foundation / cpython` for `python / python`: no word is common."""
    row = install_tool(install)
    publish(
        *described(5, [TOOL], PROJECT),
        cve("CVE-2026-0900", **author("< 1.4", "Engine", "Example Project")),
    )
    names, _ = chosen_and_doubts(row)
    assert PROJECT in names
    # The NVD has not analyzed it: without the name of the author, nobody would see it.
    assert "CVE-2026-0900" in show(row)[1]


@pytest.mark.parametrize(
    ("same", "elsewhere", "beside", "is_chosen", "is_doubt"),
    [
        (5, 0, 0, True, False),
        (5, 0, 4, True, False),  # the NVD also names a library
        (4, 0, 0, False, True),  # too few
        (5, 1, 0, False, True),
        (3, 3, 0, False, True),
        (3, 4, 0, False, False),  # mostly another product
        (2, 0, 0, False, False),
        (0, 0, 9, False, False),  # the library itself, that the tool contains
    ],
)
def test_name_of_the_authors_needs_the_nvd(
    data, publish, install, same, elsewhere, beside, is_chosen, is_doubt
):
    row = install_tool(install)
    publish(
        *described(same, [TOOL], PROJECT),
        *described(elsewhere, [("example", "suite")], PROJECT, first=200),
        *described(beside, [TOOL, ("example", "library")], PROJECT, first=300),
    )
    names, doubts = chosen_and_doubts(row)
    assert (PROJECT in names, PROJECT in doubts) == (is_chosen, is_doubt)


def test_paid_edition_described_by_its_author_is_never_chosen(data, publish, install):
    row, paid = install_tool(install), ("example", "tool enterprise")
    publish(*described(6, [TOOL], paid))
    names, doubts = chosen_and_doubts(row)
    assert paid not in names and paid in doubts


def test_name_of_the_authors_with_many_cves_that_the_nvd_has_not_analyzed(data, publish, install):
    row = install_tool(install)
    alone = [
        cve(f"CVE-2026-1{n:03}", **author("< 1.4", "Engine", "Example Project")) for n in range(60)
    ]
    publish(*described(5, [TOOL], PROJECT), *alone)
    assert PROJECT in chosen_and_doubts(row)[0]


def test_name_of_the_authors_in_the_list_of_a_person(data, publish, install, decide, admin_client):
    row = install()
    decide(row, TOOL)
    publish(*described(5, [TOOL], PROJECT))
    assert not choices.waiting()  # nothing that concerns the installed version
    publish(cve("CVE-2026-0900", **author("< 1.4", "Engine", "Example Project")))
    why = "Perhaps another name of the chosen products: example project / engine"
    assert choices.waiting() == {row.component_id: why}
    page = admin_client.get(f"/cves/products/{row.component_id}/").content.decode()
    assert "example project / engine" in page
    # Seen and left out: it is not signaled again.
    choices.decide(None, row.component_id, {TOOL}, shown={TOOL, PROJECT})
    assert not choices.waiting()
    choices.decide(None, row.component_id, {TOOL, PROJECT}, shown={TOOL, PROJECT})
    assert not choices.waiting()


def test_a_rejected_cve_says_nothing_about_a_name(data, publish, install):
    row = install_tool(install)
    rejected = described(1, [TOOL], PROJECT, first=200)[0]
    rejected["vulnStatus"] = "Rejected"
    publish(*described(4, [TOOL], PROJECT), rejected)
    names, doubts = chosen_and_doubts(row)
    assert PROJECT not in names and PROJECT in doubts


def test_name_of_the_authors_used_for_a_system(data, publish, install):
    """`microsoft / windows` in the NVD: these CVEs are not about the tool."""
    row, system = install_tool(install), []
    for number in range(3):
        matches = nvd(cpe("system", part="o", versionEndExcluding="1.0"))
        system.append(
            cve(f"CVE-2026-020{number}", **matches, **author("< 1.0", "Engine", "Example Project"))
        )
    publish(*described(5, [TOOL], PROJECT), *system)
    names, doubts = chosen_and_doubts(row)
    assert PROJECT not in names and PROJECT in doubts


def test_included_code_has_the_name_of_the_authors_too(data, publish, install):
    row = install_tool(install)
    Component.objects.update(cve_names=[], includes=[["example / tool", []]])
    publish(*described(5, [TOOL], PROJECT))
    [included] = Decision.objects.get(component=row.component).included
    assert list(PROJECT) in included["names"]


def test_the_same_version_on_many_servers_is_read_once(data, install):
    for number in range(5):
        install(server=f"web-{number}")
    install("1.3.0", server="web-1")
    assert len(open_rows()) == 2
    assert versions_by_component() == {
        Component.objects.get().pk: {("1.2.0", False), ("1.3.0", False)}
    }


@pytest.mark.parametrize("key", ["", choices.EDITIONS_SHOWN])
def test_the_lists_of_a_person_are_read_together(
    data,
    install,
    publish,
    key,
):
    """The home page asked for ten queries for each one."""

    def add(name):
        publish(*(cve(f"CVE-2026-9{name[4:]}{n}", **nvd(cpe(name))) for n in range(10, 13)))
        row = install(name=name)
        decision = Decision.objects.create(
            component=row.component,
            decided_at=timezone.now(),
            detectors=choices.detectors_of(row.component),
            key=key,
        )
        decision.choices.create(vendor="example", product=name)

    def number():
        with CaptureQueriesContext(connection) as found:
            assert choices.waiting() == {}
        return len(found)

    add("list1")
    add("list2")
    few = number()
    for item in range(3, 9):
        add(f"list{item}")
    assert number() == few


def save(client, url, data, **options):
    """Save the page as it is displayed: the detectors that were shown go with the products."""
    page = client.get(url).content.decode()
    detectors = re.search(r'name="detectors" value="(\w+)"', page)
    detectors = detectors[1] if detectors else ""
    known = re.search(r'name="known" value="(\d+)"', page)
    shown = {"detectors": detectors, "known": known[1] if known else ""}
    return client.post(url, {**shown, **data}, **options)


@pytest.mark.parametrize("decision", ["products", "none"])
@pytest.mark.parametrize("field", ["kept", "missing"])
def test_new_detectors_are_not_confirmed_unseen(
    data, install, decide, admin_client, decision, field
):
    row = install()
    decide(row, TOOL)
    url = f"/cves/products/{row.component_id}/"
    page = admin_client.get(url).content.decode()
    key = Name.objects.get(vendor="example", product="tool").pk
    form = {"decision": decision, "shown": f"name:{key}"}
    if decision == "products":
        form["product"] = f"name:{key}"
    if field == "kept":
        form["detectors"] = re.search(r'name="detectors" value="(\w+)"', page)[1]
    row.component.detectors.create(type="docker", target="example/fork")
    page = admin_client.post(url, form, follow=True).content.decode()
    assert "Not saved: the products or the detectors changed meanwhile." in page
    assert "example/fork" in page  # displayed now
    assert "detectors changed" in choices.waiting()[row.component_id]
    assert save(admin_client, url, form | {"detectors": digest(page)}).status_code == 302
    assert choices.waiting() == {}


def digest(page):
    return re.search(r'name="detectors" value="(\w+)"', page)[1]


@pytest.mark.django_db(transaction=True)
def test_a_decision_is_saved_in_one_transaction(admin_client):
    """The other tests are already in a transaction: they cannot see that it is missing."""
    component = Component.objects.create(name="tool")
    form = {"decision": "none"}
    assert save(admin_client, f"/cves/products/{component.pk}/", form).status_code == 302
    assert Decision.objects.get().component == component


def test_the_lists_read_together_do_not_mix(imported, publish):  # noqa: F811
    """A name already chosen in a list is still another name of the product for the next one."""
    both = author("< 1.4", "Tool suite", "Acme") | nvd(cpe(versionEndExcluding="1.4"))
    publish(*(cve(f"CVE-2026-00{number}", **both) for number in range(60, 66)))
    tool, other = Name.objects.get(vendor="example"), Name.objects.get(vendor="acme")
    (first, doubts), chosen = described_as_of([[tool], [tool, other]])
    assert [name for name, _ in first + doubts] == [other]
    assert chosen == ([], [])


def packaged(package="tool:20/tool", product="Example Linux 9", vendor="Acme", **fields):
    """A distribution writes its own name as the product, and the software as the package."""
    fields = {"defaultStatus": "unaffected"} | fields
    row = {"vendor": vendor, "product": product, "packageName": package, **fields}
    return {"affected": [{"source": "x", "affectedData": [row]}]}


FIXED = [{"status": "unaffected", "version": "0:1.0-1.el9", "lessThan": "*", "versionType": "rpm"}]


def test_product_only_named_as_a_package_is_to_review(data, install, decide, publish, show):
    """Its versions are those of the distribution: they never say that this one is not affected."""
    row = install()
    decide(row, TOOL)
    publish(
        cve("CVE-2026-0071", **packaged()),
        cve("CVE-2026-0072", **packaged("tool", defaultStatus="affected", versions=FIXED)),
        cve("CVE-2026-0073", **packaged("other")),
        cve("CVE-2026-0074", **packaged(product="Tool", vendor="Someone")),  # another software
        cve("CVE-2026-0075", **packaged(), **nvd(cpe(versionEndExcluding="1.1"))),  # known
    )
    found = {result.cve: result for result in Result.objects.filter(closed_at=None)}
    assert {"CVE-2026-0071", "CVE-2026-0072"} <= found.keys()
    assert not found.keys() & {"CVE-2026-0073", "CVE-2026-0074", "CVE-2026-0075"}
    assert found["CVE-2026-0071"].kind == "review"
    assert "Acme / tool:20/tool" in found["CVE-2026-0071"].reason
    assert "Acme / tool:20/tool" in show(row)[1]
    # Withdrawn: closed as any other one.
    publish(cve("CVE-2026-0071", **packaged("other"), modified="2026-12-27T11:00:00.000"))
    assert Result.objects.get(cve="CVE-2026-0071").closed_at


def test_the_name_of_a_package_never_changes_the_choice(data, install, publish, admin_client):
    row = install()
    before = list(choices.candidates(row.component))
    publish(cve("CVE-2026-0071", **packaged()), cve("CVE-2026-0072", **packaged("tool")))
    after = choices.candidates(row.component)
    assert [item.label for item in after] == [item.label for item in before]
    assert not Name.objects.filter(vendor="acme").exclude(product="example linux 9").exists()


def test_the_package_of_an_included_code_is_to_review(data, install, decide, publish):
    row = install(name="suite")
    row.component.includes = [["example / tool", ["parser"]]]
    row.component.save()
    decide(row, ("example", "suite"))
    text = "A fault in the {} of tool."
    for number, word in ((71, "parser"), (72, "printer")):
        words = [{"lang": "en", "value": text.format(word)}]
        publish(cve(f"CVE-2026-00{number}", **packaged(), descriptions=words))
    found = {result.cve: result.reason for result in Result.objects.filter(closed_at=None)}
    assert "included in this software" in found["CVE-2026-0071"]
    assert "CVE-2026-0072" not in found
