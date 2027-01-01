"""Update of an installation whose index was built before the old format `cpe:/` was read."""

import pytest
from django.db import connection
from django.db.migrations.executor import MigrationExecutor
from django.utils import timezone

from matching import index
from matching.models import Failure, Index, Listing, Name

FORMER, NEW = [("matching", "0004_automatic_products")], [("matching", "0005_old_cpe_names")]
CPES = {
    "CVE-2026-0001": ["cpe:/a:example:tool:1.0"],
    "CVE-2026-0002": ["cpe:2.3:a:example:tool:*:*:*:*:*:*:*:*"],
    "CVE-2026-0003": [],
    "CVE-2026-0004": ["cpe:/a:example:tool"],
}


def save(apps, cpes):
    model = apps.get_model("nvd", "Vulnerability")
    for cve, names in cpes.items():
        item = {"vendor": "Example", "product": "Suite", "cpes": names, "versions": []}
        content = {"configurations": [], "affected": [item], "scores": [], "exploited": ""}
        dates = {"modified_at": timezone.now(), "published_at": timezone.now()}
        model.objects.create(cve=cve, status="Received", content=content, **dates)
        apps.get_model("matching", "Listing").objects.create(
            cve=cve, names=[], serial=1, is_unlinked=False, is_unreadable=cve.endswith("4")
        )
    apps.get_model("matching", "Index").objects.create(pk=1, serial=1, is_complete=True)


def finish():
    executor = MigrationExecutor(connection)
    executor.migrate(executor.loader.graph.leaf_nodes())


@pytest.fixture
def last_tables(transactional_db):
    """The next tests need every table."""
    yield
    finish()
    assert Failure._meta.db_table in connection.introspection.table_names()


@pytest.mark.usefixtures("last_tables")
@pytest.mark.parametrize("cpes", [CPES, {"CVE-2026-0002": CPES["CVE-2026-0002"]}])
def test_only_the_cves_with_the_old_format_are_listed_again(cpes):
    apps = MigrationExecutor(connection).migrate(FORMER).apps
    save(apps, cpes)
    MigrationExecutor(connection).migrate(NEW)
    lost = {"CVE-2026-0001"} & cpes.keys()
    assert set(Listing.objects.values_list("cve", flat=True)) == cpes.keys() - lost
    assert Index.objects.get().is_complete is not bool(lost)
    finish()
    assert index.build(lambda: None, 60)
    if lost:
        key = Name.objects.get(vendor="example", product="tool").pk
        assert key in Listing.objects.get(cve="CVE-2026-0001").names


@pytest.mark.usefixtures("last_tables")
@pytest.mark.django_db(transaction=True)
def test_the_cves_with_a_package_are_listed_again():
    former, new = [("matching", "0006_failure")], [("matching", "0007_listing_packages")]
    apps = MigrationExecutor(connection).migrate(former).apps
    save(apps, {"CVE-2026-0001": [], "CVE-2026-0002": [], "CVE-2026-0004": []})
    for row in apps.get_model("nvd", "Vulnerability").objects.exclude(cve="CVE-2026-0002"):
        row.content["affected"][0]["packageName"] = "tool"
        row.save()
    # Unreadable: its former names are the only ones known, and must not be lost.
    apps.get_model("matching", "Listing").objects.filter(cve="CVE-2026-0004").update(names=[7])
    MigrationExecutor(connection).migrate(new)
    kept = apps.get_model("matching", "Listing").objects.order_by("cve")
    assert list(kept.values_list("cve", "names")) == [("CVE-2026-0002", []), ("CVE-2026-0004", [7])]
    assert not Index.objects.get().is_complete and index.build(lambda: None, 60)
    assert Listing.objects.get(cve="CVE-2026-0001").packages == ["tool"]


@pytest.mark.usefixtures("last_tables")
@pytest.mark.django_db(transaction=True)
def test_the_packages_with_one_letter_are_listed_again():
    former, new = [("matching", "0009_packages_compared")], [("matching", "0010_short_packages")]
    names = ["r", "team:R", "stream:4/r2", "R-core", "ruby", "tool:r/ruby", "r"]
    names += ["r-4.3", "R 4.3", "tool:8/r_2", "r-2-server.", "4r"]
    numbers = (11, 12, 13, 15, 16, 17, 14, 21, 22, 23, 25, 26)  # 14: unreadable
    cves = [f"CVE-2026-{number:04}" for number in numbers]
    apps = MigrationExecutor(connection).migrate(former).apps
    save(apps, dict.fromkeys(cves, []))
    for cve, name in zip(cves, names, strict=True):
        row = apps.get_model("nvd", "Vulnerability").objects.get(cve=cve)
        row.content["affected"][0]["packageName"] = name
        row.save()
    MigrationExecutor(connection).migrate(new)
    assert set(Listing.objects.values_list("cve", flat=True)) == {cves[4], cves[5], cves[6]}
    assert not Index.objects.get().is_complete and index.build(lambda: None, 60)
    for cve in cves[:4] + cves[7:11]:
        assert "r" in Listing.objects.get(cve=cve).packages
