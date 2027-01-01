"""Main menu, account menu and administration area."""

import re

import pytest
from django.urls import reverse

from accounts.roles import Role
from config.navigation import ADMINISTRATION, MAIN, is_in

from .test_permissions import ACCESS, url_of

ENTRIES = [entry for _, entries in ADMINISTRATION for entry in entries]
# Outside of both menus.
OTHERS = {"cve_list": "CVEs", "cve_detail": "CVEs", "calendar": "Calendar"}
OTHERS |= {page: label for label, page, _ in MAIN if page.startswith("dashboard_")}
PAGES = [page for _, page, _ in MAIN]
MENU = [(label, "") for label, _, _ in MAIN]
SERVERS = ["server_list", "server_detail", "installation_cves"]
ALONE = {
    "set_language",
    "set_theme",
    "health",
    "login",
    "logout",
    "password_change",
    "dashboard_export",
}


def links(page, menu):
    """[(label, current)] of a menu."""
    found = re.search(rf'<nav aria-label="{menu}".*?</nav>', page, re.S)
    rows = re.findall(
        r'<a href="[^"]*"(?: aria-current="(\w+)")?>(?:<svg.*?</svg>)?([^<]*)</a>',
        found[0] if found else "",
    )
    return [(label, current) for current, label in rows]


@pytest.mark.parametrize("name", sorted(ACCESS.keys() - ALONE))
def test_every_page_has_one_place(name):
    assert len([page for _, page, prefixes in [*MAIN, *ENTRIES] if is_in(name, prefixes)]) == 1


def test_each_entry_opens_its_own_page():
    assert [page for _, page, prefixes in [*MAIN, *ENTRIES] if not is_in(page, prefixes)] == []


@pytest.mark.parametrize("role", [Role.MANAGER, Role.ADMIN])
def test_each_role_only_sees_what_it_can_open(client, make_user, role):
    client.force_login(make_user("visitor", role))
    page = client.get(reverse("job_list")).content.decode()
    assert links(page, "Main") == []  # the dashboards are only in the panel of their own pages
    expected = [label for label, name, _ in ENTRIES if role in ACCESS[name]]
    back, *found = [label for label, _ in links(page, "Administration")]
    assert back == "Back to the dashboards" and found == expected
    assert dict(links(page, "Administration"))["Job runs"] == "page"
    assert ("Users" in expected) is (role == Role.ADMIN)
    assert 'aria-current="true">Administration</a>' in page


@pytest.mark.parametrize(
    "name", ["home", "change_list", "software_list", "software_detail", *OTHERS, *SERVERS]
)
def test_dashboards_have_no_category(admin_client, make_user, name):
    page = admin_client.get(url_of(name, make_user)).content.decode()
    assert links(page, "Administration") == []
    assert f'<a href="{reverse("server_admin")}">Administration</a>' in page
    label = (
        "All servers" if name in SERVERS else "Versions in use" if "software" in name else "Home"
    )
    label = OTHERS.get(name, label)
    assert dict(links(page, "Main"))[label] == ("page" if name in PAGES else "true")


def test_page_inside_a_category(admin_client, make_user):
    page = admin_client.get(url_of("component_edit", make_user)).content.decode()
    current = [row for row in links(page, "Administration") if row[1]]
    assert current == [("Components", "true")]


def test_no_menu_without_access(client, make_user):
    assert "<nav" not in client.get(reverse("login")).content.decode()
    client.force_login(make_user("newcomer", Role.ADMIN, must_change_password=True))
    page = client.get(reverse("password_change")).content.decode()
    assert "<nav" not in page and "Administration" not in page and "Log out" in page


def test_error_pages_keep_the_menu(client, make_user):
    client.force_login(make_user("visitor"))
    assert links(client.get("/missing/").content.decode(), "Main") == MENU
    refused = client.get(reverse("user_list"))
    assert refused.status_code == 403 and "Audit log" not in refused.content.decode()


def test_servers_are_only_added_in_the_administration_area(admin_client):
    """The dashboards display, the administration area changes."""
    adding = [f'href="{reverse(name)}"' for name in ("server_create", "server_bulk")]
    page = admin_client.get(reverse("server_list")).content.decode()
    assert not [link for link in adding if link in page]
    page = admin_client.get(reverse("server_admin")).content.decode()
    assert all(link in page for link in adding)
    assert dict(links(page, "Administration"))["Servers"] == "page"
