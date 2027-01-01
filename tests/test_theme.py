"""The choice between light and dark: the system first, then the browser that chose."""

import pytest
from django.test import Client


@pytest.fixture
def viewer_client(client, make_user):
    client.force_login(make_user("viewer"))
    return client


SYSTEM = 'media="(prefers-color-scheme: dark)"'


def choose(client, theme, back="/"):
    return client.post("/theme/", {"theme": theme, "next": back})


def test_the_system_decides_at_first(db):
    page = Client().get("/login/").content.decode()
    assert page.count(SYSTEM) == 2 and "data-theme" not in page  # the styles and the logo
    assert 'content="light dark"' in page


@pytest.mark.parametrize(("theme", "media"), [("dark", "all"), ("light", "not all")])
def test_the_choice_is_kept_in_the_browser(viewer_client, theme, media):
    response = choose(viewer_client, theme, "/servers/?q=web")
    assert response["Location"] == "/servers/?q=web"
    cookie = response.cookies["theme"]
    assert (cookie["secure"], cookie["httponly"], cookie["samesite"]) == (True, True, "Lax")
    page = viewer_client.get("/servers/").content.decode()
    assert f'data-theme="{theme}"' in page and f'content="{theme}"' in page
    assert page.count(f'media="{media}"') == 2 and SYSTEM not in page


@pytest.mark.parametrize("theme", ["", "blue", '"><script>', "x" * 500])
def test_an_unknown_theme_changes_nothing(viewer_client, theme):
    assert "theme" not in choose(viewer_client, theme).cookies
    viewer_client.cookies["theme"] = theme
    page = viewer_client.get("/").content.decode()
    assert page.count(SYSTEM) == 2 and "data-theme" not in page


@pytest.mark.parametrize("back", ["https://example.com/", "//example.com/", "javascript:x", ""])
def test_it_never_sends_to_another_site(viewer_client, back):
    assert choose(viewer_client, "dark", back)["Location"] == "/"


def test_it_is_a_form_with_its_token(db):
    client = Client(enforce_csrf_checks=True)
    assert choose(client, "dark").status_code == 403
    assert client.get("/theme/").status_code == 405


def test_no_choice_where_something_would_be_lost(admin_client):
    data = {"name": "Tool", "role": "viewer", "expires_on": "2020-01-01"}
    assert 'action="/theme/"' in admin_client.get("/api-tokens/new/").content.decode()
    assert 'action="/theme/"' not in admin_client.post("/api-tokens/new/", data).content.decode()
