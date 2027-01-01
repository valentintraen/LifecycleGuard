"""The logs: one line for a refusal, and the whole trace of a real error."""

import logging

import pytest

from config import settings


@pytest.fixture
def written(monkeypatch):
    """What the console of `web` receives, with the configuration of the application."""
    logging.config.dictConfig(settings.LOGGING)
    lines = []

    class Handler(logging.Handler):
        def emit(self, record):
            lines.append(self.format(record))

    handler = Handler()
    logging.getLogger().addHandler(handler)
    yield lines
    logging.getLogger().removeHandler(handler)


def test_a_refusal_is_one_line(client, make_user, written):
    client.force_login(make_user("viewer"))
    assert client.get("/users/").status_code == 403
    [line] = [line for line in written if "/users/" in line]
    assert "Forbidden" in line and "Traceback" not in line and "\n" not in line


def test_an_error_keeps_its_trace(client, make_user, written, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("broken")

    client.force_login(make_user("viewer"))
    client.raise_request_exception = False
    monkeypatch.setattr("dashboards.services.changes", fail)
    assert client.get("/").status_code == 500
    assert any("Traceback" in line and "RuntimeError: broken" in line for line in written)
