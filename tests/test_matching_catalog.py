"""The real components of the catalog find the CVEs under every name of their product (CVE-2)."""

from datetime import timedelta

import pytest
from django.conf import settings

from catalog.loader import load, parse
from catalog.models import Component
from jobs.services import call_all
from lifecycle.models import Product
from matching import compare
from matching.models import Decision

from .nvd_files import cve
from .test_matching import author, cpe, data, found, install, nvd, publish, show  # noqa: F401
from .test_nvd_import import clock, imported, site, work  # noqa: F401

pytestmark = pytest.mark.django_db


@pytest.fixture
def catalog(db):
    files = ("starter", "products")
    texts = [(settings.BASE_DIR / "catalog" / f"{name}.toml").read_text() for name in files]

    # As endoflife.date publishes them.
    for name, vendor, product in (("dotnet", "microsoft", ".net"), ("nodejs", "nodejs", "node.js")):
        Product.objects.create(
            name=name,
            label=name,
            identifiers=[f"cpe:2.3:a:{vendor}:{product}"],
            confirmed_at="2026-01-01T00:00Z",
        )

    def add(name):
        entries = {name: entry for text in texts for name, entry in parse(text).items()}
        load({name: entries[name]})

    return add


NODE = {"product": "node.js", "vendor": "nodejs"}


def exactly(vendor, product, version):
    criteria = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    return {"vulnerable": True, "criteria": criteria}


def by_node(text):
    return author(text, "node", "nodejs")


def test_node_js_under_the_name_of_its_authors(imported, publish, install, show, catalog):  # noqa: F811
    """`nodejs / node` for the authors, `nodejs / node.js` for the NVD: 74 CVEs were missing."""
    catalog("nodejs")
    row = install("20.5.1", name="nodejs")
    publish(
        *(
            cve(f"CVE-2023-01{n:02}", **nvd(cpe(**NODE, versionEndExcluding="18.1")), **by_node(t))
            for n, t in enumerate(["< 18.1"] * 6)
        ),
        cve("CVE-2026-0201", **by_node("< 20.9.0")),  # never analyzed by the NVD
        # Analyzed, but the NVD forgets this branch.
        cve("CVE-2026-0202", **nvd(exactly("nodejs", "node.js", "22.1.0")), **by_node("< 20.9.0")),
        cve(
            "CVE-2026-0203",
            **nvd(cpe(**NODE, versionStartIncluding="20.0.0", versionEndExcluding="20.4.0")),
            **by_node("< 20.4.0"),
        ),
    )
    names = {(one.vendor, one.product) for one in Decision.objects.get().choices.all()}
    assert names == {("nodejs", "node.js"), ("nodejs", "node")}
    assert found(row) == {"CVE-2026-0201": "author", "CVE-2026-0202": "review"}
    page = show(row)[1]
    assert "CVE-2026-0201" in page and "CVE-2026-0202" in page and "CVE-2026-0203" not in page


@pytest.mark.parametrize(
    ("name", "version", "usual", "other"),
    [
        ("docker", "27.0.3", ("docker", "docker"), ("moby", "moby")),
        ("docker", "27.0.3", ("docker", "docker"), ("mobyproject", "moby")),
        ("dotnet", "10.0.1", ("microsoft", ".net"), ("Microsoft", ".NET 10.0 runtime")),
        ("dotnet", "8.0.11", ("microsoft", ".net"), ("Microsoft", ".NET 8.0 installed on Linux")),
    ],
)
def test_other_name_of_the_product(
    imported,  # noqa: F811
    publish,  # noqa: F811
    install,  # noqa: F811
    catalog,
    name,
    version,
    usual,
    other,
):
    """Not analyzed by the NVD: only the name of the author can find it."""
    catalog(name)
    row = install(version, name=name)
    vendor, product = usual
    publish(
        cve("CVE-2023-0101", **nvd(cpe(product, vendor, versionEndExcluding="1.0"))),
        cve("CVE-2026-0201", **author("< 99.0", other[1], other[0])),
    )
    assert found(row) == {"CVE-2026-0201": "author"}


def test_windows_only_name_is_not_the_product(imported, publish, install, catalog):  # noqa: F811
    catalog("dotnet")
    row = install("10.0.1", name="dotnet")
    publish(
        cve("CVE-2023-0101", **nvd(cpe(".net", "microsoft", versionEndExcluding="1.0"))),
        cve("CVE-2026-0201", **author("< 99.0", ".NET 10.0 installed on Windows", "Microsoft")),
    )
    assert found(row) == {}


def test_the_framework_of_laravel_has_other_versions(imported, publish, install, catalog):  # noqa: F811
    """13.49 beside 13.11 for the image: never compared, so never closed either."""
    catalog("laravel")
    row = install("13.11.0", name="laravel")
    publish(
        cve("CVE-2023-0101", **nvd(cpe("laravel", "laravel", versionEndExcluding="1.0"))),
        cve("CVE-2026-0201", **nvd(cpe("framework", "laravel", versionEndExcluding="13.12"))),
        cve("CVE-2026-0202", **author("< 13.2", "framework", "laravel")),
    )
    assert found(row) == {"CVE-2026-0201": "review", "CVE-2026-0202": "review"}


def test_a_new_name_reaches_the_choices_that_exist(
    imported,  # noqa: F811
    publish,  # noqa: F811
    install,  # noqa: F811
    clock,  # noqa: F811
    catalog,
):
    """Loaded and chosen by version 1.0.0 rc2, and no CVE has changed since."""
    catalog("dotnet")
    Component.objects.update(cve_names=[])
    row = install("10.0.1", name="dotnet")
    publish(
        cve("CVE-2023-0101", **nvd(cpe(".net", "microsoft", versionEndExcluding="1.0"))),
        cve("CVE-2026-0201", **author("< 99.0", ".NET 10.0 runtime", "Microsoft")),
    )
    assert found(row) == {}
    catalog("dotnet")  # at the next deployment
    clock.now += timedelta(minutes=1)
    call_all([compare.request])
    work()
    assert found(row) == {"CVE-2026-0201": "author"}
