import re
from types import SimpleNamespace

import pytest
from django.conf import settings
from django.test import Client

from config import health

POLICY = {
    "default-src 'none'",
    "style-src 'self'",
    "img-src 'self'",
    "form-action 'self'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
}
TEMPLATES = sorted((settings.BASE_DIR / "templates").rglob("*.html"))


def policy(response):
    return set(response.get("Content-Security-Policy", "").split("; "))


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("url", "status"), [("/login/", 200), ("/", 302), ("/health/", 200), ("/missing/", 404)]
)
def test_every_response_has_the_policy(client, url, status):
    response = client.get(url)
    assert response.status_code == status and policy(response) == POLICY


@pytest.mark.django_db
def test_refusals_have_the_policy(client, make_user):
    client.force_login(make_user("bob"))
    assert policy(client.get("/users/")) == POLICY
    response = Client(enforce_csrf_checks=True).post("/login/")
    assert response.status_code == 403 and policy(response) == POLICY


def test_static_files_have_the_policy(client, settings):
    settings.WHITENOISE_USE_FINDERS = True
    response = client.get("/static/brand/logo.svg")
    assert response.status_code == 200 and policy(response) == POLICY


@pytest.mark.parametrize("debug", [False, True])
def test_only_the_debug_page_of_django_has_no_policy(client, settings, monkeypatch, debug):
    """It needs inline styles, and only exists in development."""

    def broken():
        raise RuntimeError

    monkeypatch.setattr(health, "connection", SimpleNamespace(cursor=broken))
    client.raise_request_exception = False
    settings.DEBUG = debug
    response = client.get("/health/")
    assert response.status_code == 500
    assert policy(response) == ({""} if debug else POLICY)


@pytest.mark.parametrize("template", TEMPLATES, ids=lambda path: path.name)
def test_templates_need_nothing_that_the_policy_blocks(template):
    text = template.read_text()
    assert not re.search(r"<(script|style|iframe|object|embed|base)\b", text, re.IGNORECASE)
    assert not re.search(r"<[^>]*\s(style|on[a-z]+)\s*=", text, re.IGNORECASE)
    assert not re.search(
        r"""(src|srcset|href|action)\s*=\s*["'](https?:|//|data:|javascript:)""", text
    )
