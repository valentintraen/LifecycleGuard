"""The application in a real browser, as a person uses it. See docs/architecture.md.

A page is opened by its internal name, and an element is found by its role and its text.
"""

import os
from datetime import UTC, datetime, timedelta

import pytest
from django.contrib.sessions.backends.db import SessionStore
from django.urls import reverse
from django.utils import timezone
from playwright.sync_api import sync_playwright

from accounts.roles import Role

# Playwright runs an event loop in the thread of the tests. Nothing else uses it.
os.environ["DJANGO_ALLOW_ASYNC_UNSAFE"] = "true"

START = datetime(2026, 12, 27, 12, tzinfo=UTC)  # the day of the fictional data of the tests


@pytest.fixture
def clock(monkeypatch):
    """The day of the fictional data, but the time goes by."""

    class Clock:
        def __init__(self):
            self.offset = START - datetime.now(UTC)

        @property
        def now(self):
            return datetime.now(UTC) + self.offset

        @now.setter
        def now(self, value):
            self.offset = value - datetime.now(UTC)

    clock = Clock()
    monkeypatch.setattr(timezone, "now", lambda: clock.now)
    return clock


@pytest.fixture(scope="session")
def chromium():
    with sync_playwright() as playwright:
        # Second protection, for what does not go through a page: only this machine has a name.
        rules = "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
        browser = playwright.chromium.launch(args=[rules])
        yield browser
        browser.close()


class Person:
    """Someone in front of the browser."""

    def __init__(self, browser, address, user):
        self.address, self.problems = address, []
        self.context = browser.new_context(
            base_url=address, viewport={"width": 1280, "height": 800}, locale="en-GB"
        )
        self.context.set_default_timeout(5000)
        if user:
            self.log_in(user)
        self.context.route("**/*", self._only_the_application)
        self.context.on("request", self._note_another_machine)  # after a redirect too
        self.context.on("weberror", lambda error: self.problems.append(str(error.error)))
        self.page = self.context.new_page()
        self.page.on("console", self._listen)

    def log_in(self, user):
        session = SessionStore()
        session["_auth_user_id"] = str(user.pk)
        session["_auth_user_backend"] = "accounts.backends.LockoutBackend"
        session["_auth_user_hash"] = user.get_session_auth_hash()
        session.create()
        cookie = {"name": "sessionid", "value": session.session_key, "url": self.address}
        self.context.add_cookies([cookie])

    def _only_the_application(self, route):
        if self._is_in_the_application(route.request):
            route.continue_()
        else:
            route.abort()

    def _is_in_the_application(self, request):
        return request.url.startswith(f"{self.address}/")

    def _note_another_machine(self, request):
        if not self._is_in_the_application(request):
            self.problems.append(f"request to another machine: {request.url}")

    def _listen(self, message):
        # A page can answer with an error: the tests check it. Its style and images cannot.
        is_answer = "Failed to load resource" in message.text
        is_page = message.location["url"] == self.page.url
        if message.type in ("error", "warning") and not (is_answer and is_page):
            self.problems.append(f"{message.text} {message.location['url']}")

    def open(self, name, *args, query=""):
        return self.page.goto(reverse(name, args=args) + query)

    def press(self, name, role="button"):
        self.page.get_by_role(role, name=name, exact=True).click()

    def row(self, text):
        return self.page.get_by_role("row").filter(has_text=text)

    def text(self):
        return self.page.get_by_role("main").inner_text()

    def close(self):
        self.context.close()


@pytest.fixture
def person(chromium, transactional_db, clock, live_server, settings, make_user):
    """person(role) opens a browser. What it complained about is checked at the end."""
    # The date of the server is fictional: the real browser would drop a cookie that has a date.
    settings.SESSION_EXPIRE_AT_BROWSER_CLOSE = True
    settings.CSRF_COOKIE_AGE = None
    address = live_server.url.replace("localhost", "127.0.0.1")
    opened = []

    def open_browser(role=None, name=""):
        user = make_user(name or f"{role}-{len(opened)}", role) if role else None
        opened.append(Person(chromium, address, user))
        return opened[-1]

    yield open_browser
    for one in opened:
        one.close()
    assert [problem for one in opened for problem in one.problems] == []


@pytest.fixture
def admin_page(person):
    return person(Role.ADMIN)


@pytest.fixture
def manager_page(person):
    return person(Role.MANAGER)


@pytest.fixture
def viewer_page(person):
    return person(Role.VIEWER)


def later(clock, **delay):
    clock.now += timedelta(**delay)
