"""A filter that a page does not know is said on the page."""

import re

import pytest
from django.urls import Resolver404, resolve

from accounts.roles import Role
from catalog.models import Component

from .browser.test_pages import ACTIONS, args, url_of  # noqa: F401
from .test_exemptions import mark  # noqa: F401
from .test_language import visitor  # noqa: F401
from .test_nvd_import import clock, imported, site  # noqa: F401
from .test_permissions import ACCESS

SAID = "This page does not know this filter of its address"


def addresses(args, *, only=None):  # noqa: F811
    names = [n for n in ACCESS if n not in ACTIONS and n != "logout"]
    names = [n for n in names if only is None or only in ACCESS[n]]
    return [url_of(n, args) for n in names] + ([] if only else args["more"])


def test_every_page_says_it(visitor, args):  # noqa: F811
    seen = 0
    for url in addresses(args):
        joint = "&" if "?" in url else "?"
        page = visitor.get(f"{url}{joint}no-such-filter=1")
        if page.status_code != 200 or "<main" not in page.content.decode(errors="ignore"):
            continue
        seen += 1
        assert f"{SAID}: no-such-filter." in page.content.decode(), url
    assert seen > 40


def test_no_link_of_the_product_causes_it(visitor, args):  # noqa: F811
    left, seen, wrong = addresses(args), {}, set()
    while left:
        url = left.pop()
        try:
            view = resolve(url.partition("?")[0]).url_name
        except Resolver404:
            continue  # a file of the style
        names = view, *sorted(re.findall(r"[?&](\w+)=", url))
        if names in seen or view == "logout":
            continue
        seen[names] = url
        response = visitor.get(url)
        if response.status_code != 200 or "text/html" not in response["Content-Type"]:
            continue
        page = response.content.decode()
        if SAID in page:
            wrong.add(url)
        for link in re.findall(r'href="([^"#]+)', page):
            link = link.replace("&amp;", "&")
            if link.startswith("?"):
                left.append(url.partition("?")[0] + link)
            elif link.startswith("/") and not link.startswith("//"):
                left.append(link)
    assert wrong == set()
    assert len([names for names in seen if len(names) > 1]) > 25


@pytest.mark.parametrize(
    ("query", "shown"),
    [
        ("priorty=1&priority=1", "priorty"),
        ("a=1&b=2", "a, b"),
        ("a=1&a=2", "a"),
        ("<b>x</b>=1", "?"),
        ("Call+this+number=1", "?"),
        ("a=&b=&c=&d=&e=&f=", "a, b, c, d, e, …"),
        ("priority=1&page=1&select=all", None),
        ("", None),
    ],
)
def test_what_is_written(admin_client, query, shown):
    page = admin_client.get(f"/cves/?{query}").content.decode()
    assert (f"{SAID}: {shown}." in page) if shown else (SAID not in page)


def test_a_visitor_sees_nothing_of_it(client, db):
    assert SAID not in client.get("/login/?anything=1").content.decode()


def test_the_same_for_a_viewer(client, make_user, args):  # noqa: F811
    client.force_login(make_user("vera", Role.VIEWER))
    assert SAID in client.get("/software/?anything=1").content.decode()


WRONG = "The value of this filter of the address is not valid"


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("/cves/?priority=7", "Priority"),
        ("/cves/?priority=7&severity=x&tag=999999", "Priority, Severity (CVSS), Tag"),
        ("/dashboards/eol/?state=zz", "End of life"),
        ("/software/?state=zz", "End of life"),
        ("/servers/?status=zz", "Status"),
        ("/calendar/?months=7", "Period"),
        ("/jobs/?status=zz", "Status"),
        ("/cves/?priority=1", None),
        ("/cves/?priority=", None),
        ("/cves/", None),
        ("/calendar/", None),
        # Nothing is displayed then: the list is not wider.
        ("/dashboards/server/?server=999999", None),
        ("/dashboards/history/?server=999999", None),
    ],
)
def test_a_wrong_value_is_said_at_the_top(admin_client, url, shown):
    page = admin_client.get(url).content.decode()
    top = page.partition("<h1>")[0]
    assert (f"{WRONG}: {shown}. It was not applied" in top) if shown else (WRONG not in page)


def test_a_wrong_value_is_never_repeated(admin_client):
    page = admin_client.get("/cves/?priority=Call+this+number").content.decode()
    assert "Call this number" not in page.partition("<h1>")[0].partition("<main")[2]


def test_a_search_that_finds_nothing_is_not_wider(admin_client, db):
    url = f"/cves/products/{Component.objects.create(name='tool').pk}/"
    page = admin_client.get(url, {"q": "x" * 200}).content.decode()
    assert "at most 100" in page and WRONG not in page
