import json
from datetime import timedelta

import pytest
from django.conf import settings
from django.utils import timezone

from audit.models import AuditEntry
from catalog.loader import load, parse
from catalog.models import Component
from jobs.models import Job
from jobs.services import beat
from lifecycle.models import Import, Product, ProductMatch
from lifecycle.rules import MAX_AGE, Suggester, is_stale

from .test_eol_feed import RECORDED

PRODUCTS = [
    (row["name"], row["label"], row["aliases"], [item["id"] for item in row["identifiers"]])
    for row in json.loads(RECORDED)["result"]
]
STARTER = parse((settings.BASE_DIR / "catalog" / "starter.toml").read_text())
NOW = timezone.now()


# Rules


def test_stale_after_seven_days():
    assert MAX_AGE == timedelta(days=7)
    assert not is_stale(NOW - MAX_AGE, NOW)
    assert is_stale(NOW - MAX_AGE - timedelta(seconds=1), NOW)
    assert is_stale(None, NOW)


@pytest.mark.parametrize(
    ("name", "detectors", "expected"),
    [
        ("postgresql_server", [], "postgresql"),
        ("python3", [], "python"),
        ("PostgreSQL", [], "postgresql"),
        ("elasticsearch_docker", [], "elasticsearch"),
        ("my database", [("package", "postgresql-1[0-9]")], None),
        ("my database", [("docker", "postgres")], "postgresql"),
        ("web server", [("package", "httpd")], "apache-http-server"),
        ("web server", [("package", "nginx-core"), ("package", "nginx")], "nginx"),
        ("interpreter", [("package", "python3.1[0-9]")], "python"),
        ("web server", [("command", "nginx")], None),
        ("private-application", [("docker", "registry.example.com/private")], None),
        ("server", [], None),
        ("7", [], None),
    ],
)
def test_first_suggestion(name, detectors, expected):
    found = Suggester(PRODUCTS).suggest(name, "", detectors)
    assert (found[0][0] if found else None) == expected


def test_catalog_comes_first_and_an_alias_is_accepted():
    suggester = Suggester(PRODUCTS)
    assert suggester.suggest("python3", "postgres", [])[0] == ("postgresql", "named by the catalog")
    assert ("python", "same name") in suggester.suggest("python3", "postgres", [])
    assert suggester.suggest("private", "unknown-product", []) == []


def test_every_product_named_by_the_catalog_exists():
    names = {name for name, *_ in PRODUCTS}
    assert {entry.eol for entry in STARTER.values() if entry.eol} <= names
    # Every product of the site on 2026-12-28.
    names = (settings.BASE_DIR / "tests/data/endoflife-names.txt").read_text().split()
    defaults = parse((settings.BASE_DIR / "catalog" / "products.toml").read_text())
    assert {entry.eol for entry in defaults.values()} <= set(names)


@pytest.mark.parametrize("name", ["mysql_server", "mysql_client"])
def test_percona_follows_mysql(name):
    """Decided by the project owner: Percona Server is detected by these components."""
    entry = STARTER[name]
    assert any("percona-server" in detector.target for detector in entry.detectors)
    detectors = [(detector.type, detector.target) for detector in entry.detectors]
    assert Suggester(PRODUCTS).suggest(name, entry.eol, detectors)[0] == (
        "mysql",
        "named by the catalog",
    )


# Hint of the catalog


@pytest.mark.django_db
def test_hint_reaches_the_components_already_loaded():
    text = '[app]\n{}detectors = [{{ package = "app" }}]\n[b]\ndetectors = [{{ package = "b" }}]\n'
    load(parse(text.format("")))
    Component.objects.filter(name="b").update(name="renamed")
    entries = AuditEntry.objects.count()
    load(parse(text.format('eol = "nodejs"\n').replace("[b]", '[b]\neol = "python"')))
    hints = dict(Component.objects.values_list("name", "eol_hint"))
    assert hints == {"app": "nodejs", "renamed": ""}
    assert AuditEntry.objects.count() == entries


# Pages


@pytest.fixture
def product(db):
    product = Product.objects.create(name="mysql", label="MySQL", confirmed_at=NOW)
    product.cycles.create(name="8.4", is_eol=False, eol_date="2032-04-30")
    product.cycles.create(name="9.7", is_eol=False)
    product.cycles.create(name="5.0", is_eol=True)
    Product.objects.create(name="python", label="Python", confirmed_at=NOW)
    Import(generated_at=NOW, succeeded_at=NOW).save()
    beat()
    return product


@pytest.fixture
def component(db):
    return Component.objects.create(name="mysql_server", eol_hint="mysql")


def match_url(component):
    return f"/eol/components/{component.pk}/"


def matches():
    return {
        match.component.name: match.product and match.product.name
        for match in ProductMatch.objects.select_related("component", "product")
    }


def test_nothing_applies_without_a_confirmation(admin_client, component, product):
    content = admin_client.get("/eol/").content.decode()
    assert "Suggested" in content and f'value="{component.pk}:mysql"' in content
    assert "checked" not in content
    admin_client.get(match_url(component) + "?product=mysql")
    assert matches() == {}


def test_confirm_several_suggestions(admin_client, component, product):
    python = Component.objects.create(name="python3")
    Component.objects.create(name="other")
    AuditEntry.objects.all().delete()
    values = [f"{component.pk}:mysql", f"{python.pk}:python"]
    admin_client.post("/eol/confirm/", {"match": values})
    assert matches() == {"mysql_server": "mysql", "python3": "python"}
    entries = AuditEntry.objects.order_by("pk")
    assert [(e.author_name, e.action, e.object_name, e.details) for e in entries] == [
        ("alice", "EOL product chosen", "mysql_server", {"product": ["not decided", "mysql"]}),
        ("alice", "EOL product chosen", "python3", {"product": ["not decided", "python"]}),
    ]


@pytest.mark.parametrize("value", ["", "x:mysql", "999:mysql", "{pk}:unknown", "{pk}", "{pk}:"])
def test_wrong_confirmation_is_refused(admin_client, component, product, value):
    response = admin_client.post("/eol/confirm/", {"match": value.format(pk=component.pk)})
    assert response.status_code == 302 and matches() == {}


def test_a_decision_is_not_replaced_by_a_suggestion(admin_client, component, product):
    """Two people decide at the same time: the list displayed to the second one is outdated."""
    ProductMatch.objects.create(component=component, product=None)
    admin_client.post("/eol/confirm/", {"match": f"{component.pk}:mysql"})
    assert matches() == {"mysql_server": None}


def test_choose_change_and_cancel(admin_client, component, product):
    AuditEntry.objects.all().delete()
    python = Product.objects.get(name="python")
    url = match_url(component)
    admin_client.post(url, {"decision": "product", "product": python.pk})
    assert matches() == {"mysql_server": "python"}
    admin_client.post(url, {"decision": "product", "product": product.pk})
    admin_client.post(url, {"decision": "product", "product": product.pk})  # no change
    assert matches() == {"mysql_server": "mysql"}
    admin_client.post(url, {"decision": "none", "product": product.pk})
    assert matches() == {"mysql_server": None}
    Component.objects.update(eol_hint="", name="other")
    admin_client.post(url, {"decision": "automatic"})  # no product is certain
    assert matches() == {}
    assert [e.details["product"] for e in AuditEntry.objects.order_by("pk")] == [
        ["not decided", "python"],
        ["python", "mysql"],
        ["mysql", "none"],
        ["none", "not decided"],
    ]


@pytest.mark.parametrize("data", [{}, {"decision": "product"}, {"decision": "x"}])
def test_incomplete_choice_is_refused(admin_client, component, product, data):
    assert admin_client.post(match_url(component), data).status_code == 200
    assert matches() == {}


def test_dates_always_name_the_product_they_come_from(admin_client, component, product):
    """MySQL dates are used for Percona Server: the page must say so."""
    ProductMatch.objects.create(component=component, product=product)
    content = admin_client.get(match_url(component)).content.decode()
    assert "2032-04-30" in content
    assert "Dates of the product MySQL" in content
    assert "Dates of the product MySQL" in admin_client.get("/eol/").content.decode()


def test_no_state_is_invented(admin_client, component, product):
    ProductMatch.objects.create(component=component, product=product)
    content = admin_client.get(match_url(component)).content.decode()
    assert "supported" not in content.lower()
    assert "Not published" in content and "Ended, date not published" in content


def test_text_of_the_site_is_escaped(admin_client, component, product):
    Product.objects.filter(pk=product.pk).update(label="<script>x</script>")
    ProductMatch.objects.create(component=component, product=product)
    for url in ("/eol/", match_url(component)):
        content = admin_client.get(url).content.decode()
        assert "<script" not in content and "&lt;script&gt;" in content
        assert "https://endoflife.date" not in content  # a click would name the product


# Age of the data


def test_age_of_the_data(admin_client, component, product):
    ProductMatch.objects.create(component=component, product=product)
    for url in ("/eol/", match_url(component)):
        content = admin_client.get(url).content.decode()
        assert f"{NOW:%Y-%m-%d}" in content and 'class="warning"' not in content
        Import.objects.update(succeeded_at=NOW - timedelta(days=8))
        content = admin_client.get(url).content.decode()
        assert "more than 7 days" in content and 'class="warning"' in content
        Import.objects.update(succeeded_at=NOW)


def test_failed_import_is_displayed_until_the_next_success(admin_client, component, product):
    job = Job.objects.create(
        type=Job.Type.EOL_IMPORT,
        status=Job.Status.FAILED,
        message="The site did not answer in time.",
        finished_at=NOW + timedelta(minutes=1),
    )
    for url in ("/eol/", match_url(component)):
        assert "The site did not answer in time." in admin_client.get(url).content.decode()
    Import.objects.update(succeeded_at=NOW + timedelta(minutes=2))
    assert job.message not in admin_client.get("/eol/").content.decode()


def test_product_that_was_not_updated_is_flagged(admin_client, component, product):
    old = NOW - timedelta(days=30)
    Product.objects.filter(pk=product.pk).update(problem="missing", confirmed_at=old)
    ProductMatch.objects.create(component=component, product=product)
    for url in ("/eol/", match_url(component)):
        content = admin_client.get(url).content.decode()
        assert "No longer published" in content and f"{old:%Y-%m-%d}" in content


def test_before_the_first_import(admin_client, component):
    content = admin_client.get("/eol/").content.decode()
    assert "never been imported" in content


def test_import_button(admin_client, component):
    admin_client.post("/eol/import/")
    admin_client.post("/eol/import/")
    assert Job.objects.filter(type=Job.Type.EOL_IMPORT).count() == 1


def test_filter(admin_client, component, product):
    ProductMatch.objects.create(component=component, product=product)
    Component.objects.create(name="python3")
    Component.objects.create(name="private-one")
    for show, expected in {
        "": {"mysql_server", "python3", "private-one"},
        "suggested": {"python3"},
        "chosen": {"mysql_server"},
        "undecided": {"private-one"},
    }.items():
        content = admin_client.get("/eol/", {"show": show}).content.decode()
        assert {n for n in ("mysql_server", "python3", "private-one") if n in content} == expected
