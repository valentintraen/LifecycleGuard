"""CVEs that only name a software as a package: they are never hidden behind "None found"."""

# ruff: noqa: F811
import pytest

from catalog.models import Component
from matching import index
from matching.compare import request
from matching.models import Choice, Decision, Index, Listing, Name, Result
from nvd import feed

from .nvd_files import cve
from .test_matching import BROKEN, cpe, data, decide, install, nvd, packaged, publish, show  # noqa: F401
from .test_matching_failures import worker  # noqa: F401
from .test_nvd_import import clock, imported, site, work  # noqa: F401

pytestmark = pytest.mark.django_db
SUITE = ("example", "suite")


def named(package, number=81, **fields):
    row = packaged(package, vendor="Distro", defaultStatus="affected")
    return cve(f"CVE-2026-00{number}", **row, **fields)


@pytest.fixture
def web(data, install, decide, publish, show):
    """`http_server` for the NVD, and `httpd` for the distributions: no name is common."""

    def do(product, targets=(), name="web", vendor="acme"):
        publish(cve("CVE-2026-0080", **nvd(cpe(product, vendor, versionEndExcluding="2"))))
        row = install("99.0", name)
        for target in targets:
            row.component.detectors.create(type="package", target=target)
        decide(row, (vendor, product))
        assert "None found" in show(row)[0]
        return row

    return do


@pytest.mark.parametrize(
    ("product", "targets", "name", "package"),
    [
        ("http_server", ["httpd", "apache2"], "web", "httpd"),
        ("http_server", ["httpd", "apache2"], "web", "httpd:2.4/httpd"),
        ("proxy_open_source", [], "web", "proxy:1.24/proxy"),
        ("go", [], "golang", "go-toolset:rhel8/golang"),
        ("tool_x", [], "web", "x" * 250 + ":8/tool-x"),  # the end is read before the cut
    ],
)
def test_the_package_of_a_software_has_often_another_name(
    web, publish, show, product, targets, name, package
):
    row = web(product, targets, name)
    publish(named(package))
    assert Result.objects.get(cve="CVE-2026-0081").kind == "review"
    assert "None found" not in show(row)[0]


def test_every_product_of_a_vendor(data, install, decide, publish, show):
    publish(cve("CVE-2026-0080", **nvd(cpe("vault", "acme", versionEndExcluding="2"))))
    row = install("99.0", "web")
    decide(row, ("acme", ""))
    publish(named("vault"))
    assert Result.objects.get(cve="CVE-2026-0081").kind == "review"
    # A product that appears later: its former CVEs are read too.
    publish(named("keeper", 82))
    assert not Result.objects.filter(cve="CVE-2026-0082").exists()
    publish(cve("CVE-2026-0083", **nvd(cpe("keeper", "acme", versionEndExcluding="2"))))
    assert Result.objects.get(cve="CVE-2026-0082").kind == "review"


def test_a_new_detector_is_a_new_package(web, publish, worker, show):
    row = web("http_server")
    publish(named("httpd"))
    assert not Result.objects.filter(cve="CVE-2026-0081").exists()
    row.component.detectors.create(type="package", target="httpd")
    assert "None found" not in show(row)[0]
    worker()
    assert Result.objects.get(cve="CVE-2026-0081").kind == "review"


def test_the_packages_of_an_included_component(data, install, decide, publish, worker):
    part = install("1.0", "part", server="web-2")
    decide(part, ("example", "tool"))
    row = install("99.0", "suite")
    row.component.includes = [["part", []]]
    row.component.save()
    decide(row, SUITE)
    part.component.detectors.create(type="package", target="partd")
    publish(named("partd"))
    worker()
    reason = Result.objects.get(cve="CVE-2026-0081", checked__component=row.component).reason
    assert "included in this software" in reason


@pytest.mark.parametrize("is_person", [False, True])
def test_a_component_only_known_as_a_package(
    data, install, decide, publish, show, admin_client, is_person
):
    row = install("1.0", "zorblat")
    publish(named("zorblat"), named("zorblat:8/zorblat", 82), named("other", 83))
    if is_person:
        decide(row)  # no product applies
    page = show(row)[0]
    text = "2 CVEs name a package of this component, and are not compared: CVE-2026-0082, "
    assert text + "CVE-2026-0081." in page
    assert ("No product of the NVD applies" in page) is is_person
    assert text in admin_client.get(f"/cves/products/{row.component_id}/").content.decode()


def test_a_known_cve_that_receives_a_package(web, publish):
    web("tool_x")
    publish(cve("CVE-2026-0081", **nvd(cpe("other"))))
    assert not Result.objects.filter(cve="CVE-2026-0081").exists()
    publish(named("tool-x", modified="2026-12-27T11:00:00.000"))
    assert Result.objects.get(cve="CVE-2026-0081").kind == "review"


def test_an_unreadable_cve_keeps_its_packages(web, publish, install, monkeypatch):
    monkeypatch.setattr(feed, "MAX_UNREADABLE", 1)
    row = web("tool_x")
    publish(named("tool-x"))
    publish(cve("CVE-2026-0081", modified="2026-12-27T11:30:00.000", **BROKEN))
    listing = Listing.objects.get(cve="CVE-2026-0081")
    assert listing.is_unreadable and listing.packages
    install("98.0", "web", server="web-2")
    request()
    work()
    found = Result.objects.filter(cve="CVE-2026-0081", closed_at=None)
    assert found.filter(checked__version="98.0", checked__component=row.component).exists()


def forget(vendor, product):
    keys = index.keys_of([Choice(vendor=vendor, product=product)])
    Listing.objects.filter(names__overlap=keys).delete()


def test_nothing_is_unused_while_the_names_are_listed(web, show):
    """After an update, the CVEs are listed again by the worker."""
    row = web("tool_x")
    forget("acme", "tool_x")
    assert "No CVE uses this chosen name" in show(row)[0]
    Index.objects.update(is_complete=False)
    page = show(row)[0]
    assert "No CVE uses this chosen name" not in page and "None found" not in page
    assert Name.objects.filter(vendor="acme").exists()


def test_an_automatic_name_that_no_cve_uses_is_never_none_found(data, install, publish, show):
    row = install("99.0", "suite")
    Component.objects.update(cve_names=[list(SUITE)])
    publish(cve("CVE-2026-0084", **nvd(cpe("suite", versionEndExcluding="2"))))
    assert Decision.objects.get().is_automatic and "None found" in show(row)[0]
    forget(*SUITE)
    page = show(row)[0]
    assert "None found" not in page and "No CVE uses this chosen name any more" in page


@pytest.mark.parametrize("name", ["docker", "server", "client", "agent", "common", "core", "r"])
def test_a_software_with_a_common_word_as_its_name(data, install, decide, publish, show, name):
    """`docker`, or `portainer/agent`: a doubt is to review, and never "None found"."""
    publish(cve("CVE-2026-0080", **nvd(cpe(name, "acme", versionEndExcluding="2"))))
    row = install("99.0", "web")
    row.component.detectors.create(type="docker", target=f"acme/{name}")
    decide(row, ("acme", name))
    publish(named(name), named(f"tools:8/{name}", 82))
    found = Result.objects.filter(cve__in=["CVE-2026-0081", "CVE-2026-0082"])
    assert [row.kind for row in found] == ["review", "review"]
    assert "None found" not in show(row)[0]
