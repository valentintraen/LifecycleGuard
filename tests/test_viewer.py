"""A viewer reads the dashboards, and has no way into the administration area."""

import re

from django.urls import Resolver404, resolve, reverse

from accounts.access import PUBLIC
from accounts.roles import Role
from config.navigation import ADMINISTRATION, is_in

from .browser.test_pages import ACTIONS, args, url_of  # noqa: F401
from .test_exemptions import mark  # noqa: F401
from .test_nvd_import import clock, imported, site  # noqa: F401
from .test_permissions import ACCESS

PREFIXES = [prefix for _, rows in ADMINISTRATION for _, _, own in rows for prefix in own]


def test_no_page_of_the_administration_is_for_a_viewer():
    assert [n for n in ACCESS if is_in(n, PREFIXES) and Role.VIEWER in ACCESS[n]] == []


def test_a_viewer_has_no_link_to_a_page_that_is_refused(client, make_user, args):  # noqa: F811
    """With an object of each kind: every link and every form of every page is followed."""
    client.force_login(make_user("vera", Role.VIEWER))
    names = [n for n in ACCESS if n not in ACTIONS and Role.VIEWER in ACCESS[n]]
    left, seen, wrong = [url_of(n, args) for n in names if n != "logout"] + args["more"], {}, set()
    while left:
        url = left.pop()
        try:
            view = resolve(url.partition("?")[0])
        except Resolver404:
            continue  # a file of the style
        if view.url_name in seen and seen[view.url_name] >= 5:
            continue
        seen[view.url_name] = seen.get(view.url_name, 0) + 1
        response = client.get(url)
        if response.status_code != 200:
            continue
        page = response.content.decode()
        assert "Administration" not in page, url
        for target in re.findall(r'<(?:a|form|button)[^>]*(?:href|action)="(/[^"]*)"', page):
            path = target.partition("?")[0].partition("#")[0]
            required = resolve(path).func.required_role
            if required not in (PUBLIC, Role.VIEWER):
                wrong.add((url, path))
            elif "/logout" not in path and "<form" not in target:
                left.append(target.replace("&amp;", "&"))
    assert wrong == set() and len(seen) >= 12


def test_warnings_without_data_have_no_link_either(client, make_user, site):  # noqa: F811
    """Nothing is imported: the pages say it, and say it without a link that is refused."""
    client.force_login(make_user("vera", Role.VIEWER))
    for name in ("home", "cve_list"):
        page = client.get(reverse(name)).content.decode()
        assert f'href="{reverse("nvd_data")}"' not in page
        assert "which is not completely imported" in page or name == "home"
