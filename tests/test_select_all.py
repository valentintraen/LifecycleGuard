"""Tables where several rows can be selected: "Select all" and "Select none", without JavaScript."""

import re

import pytest
from django.conf import settings
from django.utils import timezone

from accounts.roles import Role
from catalog.models import Component
from inventory.models import Server
from lifecycle.models import Product
from matching import choices
from matching.choices import Candidate
from matching.models import Decision

TEMPLATES = settings.BASE_DIR / "templates"
# A mark hides a CVE: each one is chosen by hand (CVE-13).
WITHOUT = {"exemptions/cve.html"}
KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
OTHER_KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAfHh0cGxoZGBcWFRQTEhEQDw4NDAsKCQgHBgUEAwIB"


def boxes(client, url, name):
    """{label or value: is it checked?}"""
    page = client.get(url).content.decode()
    found = re.findall(rf'<input type="checkbox" name="{name}" value="([^"]*)"([^>]*)>', page)
    return {value: rest.endswith(" checked") for value, rest in found}


def test_every_table_with_checkboxes_has_select_all():
    """Written for the future pages too."""
    found = {
        str(path.relative_to(TEMPLATES))
        for path in TEMPLATES.rglob("*.html")
        if path.name != "base.html" and 'type="checkbox"' in path.read_text()
    }
    assert found >= WITHOUT and len(found) == 8
    for name in found - WITHOUT:
        assert '{% include "pages/select_all.html"' in (TEMPLATES / name).read_text(), name


@pytest.fixture
def servers(db):
    names = ["db-1", "web-1", "web-2"]
    return [Server.objects.create(name=name, address="192.0.2.1") for name in names]


def test_servers(admin_client, servers):
    Server.objects.filter(name="web-2").update(is_suspended=True)
    keys = [str(server.pk) for server in servers[:2]]
    assert boxes(admin_client, "/servers/", "server") == dict.fromkeys(keys, False)
    assert boxes(admin_client, "/servers/?select=all", "server") == dict.fromkeys(keys, True)
    assert boxes(admin_client, "/servers/?select=none", "server") == dict.fromkeys(keys, False)
    assert boxes(admin_client, "/servers/?select=x", "server") == dict.fromkeys(keys, False)


def test_links_keep_the_filter(admin_client, servers):
    page = admin_client.get("/servers/?q=web&select=all").content.decode()
    # Without fragment: a second click on the same link would not load the page again.
    assert 'href="?q=web&amp;select=all"' in page
    assert 'href="?q=web&amp;select=none"' in page
    assert "Collect all 2 matching the filter" in page
    page = admin_client.get("/servers/?select=all").content.decode()
    assert "Collect all 3<" in page  # the selection is not a filter


def test_next_page_is_not_selected(admin_client, db):
    Server.objects.bulk_create(Server(name=f"s-{i}", address="192.0.2.1") for i in range(51))
    page = admin_client.get("/servers/?select=all").content.decode()
    assert page.count(" checked>") == 50 and "on this page" in page
    assert 'href="?page=2"' in page
    assert 'href="?page=1"' in admin_client.get("/servers/?page=2&select=all").content.decode()


def test_viewer_has_nothing_to_select(client, make_user, servers):
    client.force_login(make_user("eve", Role.VIEWER))
    page = client.get("/servers/?select=all").content.decode()
    assert "Select all" not in page and 'type="checkbox" name' not in page


def test_suggested_products(admin_client, db):
    for name in ("postgresql", "python"):
        Product.objects.create(name=name, label=name, confirmed_at=timezone.now())
        Component.objects.create(name=name)
    before = boxes(admin_client, "/eol/", "match")
    assert len(before) == 2 and not any(before.values())
    assert all(boxes(admin_client, "/eol/?select=all", "match").values())


def test_no_link_without_anything_to_select(admin_client, db):
    for url in ("/servers/", "/servers/host-keys/", "/eol/"):
        assert "Select all" not in admin_client.get(url).content.decode()


def test_no_link_when_every_row_is_excluded(admin_client, db):
    server = Server.objects.create(
        name="web-1",
        address="192.0.2.1",
        is_suspended=True,
        host_key=KEY,
        pending_host_key=OTHER_KEY,
    )
    Component.objects.create(name="private-application")
    for url in ("/servers/", "/servers/host-keys/", "/eol/"):
        page = admin_client.get(url).content.decode()
        assert "Select all" not in page and ("private" in page or server.name in page)


def test_changed_host_key_is_never_selected_with_the_others(admin_client, db):
    new = Server.objects.create(name="web-1", address="192.0.2.1", pending_host_key=KEY)
    changed = Server.objects.create(
        name="web-2", address="192.0.2.2", host_key=KEY, pending_host_key=OTHER_KEY
    )
    new, changed = (f"{one.pk}:{one.pending_fingerprint}" for one in (new, changed))
    url = "/servers/host-keys/"
    assert boxes(admin_client, url, "key") == {new: False, changed: False}
    # A browser must not restore former boxes, perhaps on other rows, when the page is loaded again.
    assert '<form method="post" class="wide" autocomplete="off">' in (
        admin_client.get(url).content.decode()
    )
    assert boxes(admin_client, url + "?select=all", "key") == {new: True, changed: False}
    assert boxes(admin_client, url + "?select=none", "key") == {new: False, changed: False}


@pytest.fixture
def tool(monkeypatch, db):
    def candidates(component, search="", cut=None):
        return [
            Candidate("example", "tool", "name:1", [1], is_chosen=True),
            Candidate("other", "tool", "name:2", [2]),
            Candidate("example", "", "vendor:1", []),
            Candidate("other", "", "vendor:2", [], is_chosen=True),
            Candidate("another", "tool", "name:3", [3], is_different=True),
        ]

    monkeypatch.setattr(choices, "candidates", candidates)
    return f"/cves/products/{Component.objects.create(name='tool').pk}/"


def products(response):
    """The values of the checked boxes, and the decision."""
    page = response.content.decode()
    checked = re.findall(r'name="product" value="([^"]*)" checked', page)
    return checked, response.context["form"]["decision"].value()


def test_products_of_the_cves(admin_client, tool):
    """Buttons, not links: what is already entered in the form is kept, and nothing is saved."""
    assert products(admin_client.get(tool))[0] == ["name:1", "vendor:2"]
    for decision in ("products", "none", "automatic"):
        data = {"decision": decision, "product": ["vendor:1"]}
        response = admin_client.post(tool, {**data, "select": "all"})
        # A whole vendor is not selected with the others, but stays selected.
        assert products(response) == (["name:1", "name:2", "vendor:1"], decision)
        assert not response.context["form"].errors
        assert products(admin_client.post(tool, {**data, "select": "none"})) == ([], decision)
    assert not Decision.objects.exists()


def test_selecting_before_any_decision(admin_client, tool):
    response = admin_client.post(tool + "?q=tool", {"select": "all"})
    assert products(response)[0] == ["name:1", "name:2"] and not response.context["form"].errors
    assert 'name="q" value="tool"' in response.content.decode()


def test_product_with_other_versions_is_selected_by_hand(admin_client, tool):
    response = admin_client.post(tool, {"select": "all"})
    assert "name:3" not in products(response)[0]
    response = admin_client.post(tool, {"select": "all", "product": ["name:3"]})
    assert "name:3" in products(response)[0]  # already selected by hand
    response = admin_client.post(tool, {"select": "none", "product": ["name:3"]})
    assert products(response)[0] == []


def test_no_button_when_everything_is_selected_by_hand(admin_client, tool, monkeypatch):
    rows = [
        Candidate("a", "", "vendor:1", []),
        Candidate("a", "b", "name:1", [1], is_different=True),
    ]
    monkeypatch.setattr(choices, "candidates", lambda component, search="", cut=None: rows)
    assert "Select all" not in admin_client.get(tool).content.decode()
    rows[0].is_chosen = True  # "Select none" is useful
    assert "Select none" in admin_client.get(tool).content.decode()


def test_what_is_selected_by_hand():
    assert not Candidate("a", "b", "", []).needs_own_decision
    assert Candidate("a", "", "", []).needs_own_decision
    assert Candidate("a", "b", "", [], is_different=True).needs_own_decision


def test_selection_that_was_sent_is_kept_after_an_error(admin_client, tool):
    response = admin_client.post(tool, {"product": "name:2", "decision": "x"})
    assert products(response)[0] == ["name:2"] and response.context["form"].errors
