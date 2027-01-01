"""Production settings, loaded in a separate process with a controlled environment."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ENV = {
    "DJANGO_SETTINGS_MODULE": "config.settings",
    "SECRET_KEY": "test-" + "abcdefghij0123456789" * 3,
    "ENCRYPTION_KEY": "test-" + "abcdefghij" * 3 + "01234567",
    "SITE_HOST": "guard.example.com",
    "DB_HOST": "db.example.com",
    "DB_NAME": "test",
    "DB_USER": "test",
    "DB_PASSWORD": "test-password",
}
ROOT = Path(__file__).resolve().parent.parent


def run(code, env):
    env = {"PATH": os.environ["PATH"], **env}
    command = [sys.executable, "-c", f"import django; django.setup()\n{code}"]
    return subprocess.run(command, env=env, cwd=ROOT, capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize(
    "name",
    ["SECRET_KEY", "ENCRYPTION_KEY", "SITE_HOST", "DB_HOST", "DB_NAME", "DB_USER", "DB_PASSWORD"],
)
@pytest.mark.parametrize("value", [None, "", "  "])
def test_missing_variable_prevents_startup(name, value):
    env = {k: v for k, v in ENV.items() if k != name}
    if value is not None:
        env[name] = value
    result = run("", env)
    assert result.returncode != 0
    assert f"Missing environment variable: {name}" in result.stderr


def test_invalid_encryption_key_prevents_startup_without_showing_it():
    result = run("", {**ENV, "ENCRYPTION_KEY": "too-short-value"})
    assert result.returncode != 0
    assert "Invalid ENCRYPTION_KEY: key 1 is not 32 bytes" in result.stderr
    assert "too-short-value" not in result.stderr


def test_https_is_enforced():
    code = """
from django.test import Client
plain = Client().get("/missing/", headers={"host": "guard.example.com"})
assert plain.status_code == 301 and plain["Location"] == "https://guard.example.com/missing/"
proxied = {"host": "guard.example.com", "x-forwarded-proto": "https"}
secure = Client().get("/", headers=proxied)
assert (secure.status_code, secure["Location"]) == (302, "/login/?next=/")
assert secure["Strict-Transport-Security"] == "max-age=2592000"
assert Client().get("/missing/", headers={**proxied, "host": "evil.example"}).status_code == 400
"""
    result = run(code, ENV)
    assert result.returncode == 0, result.stderr


def test_no_hsts_on_localhost():
    code = "from django.conf import settings; assert settings.SECURE_HSTS_SECONDS == 0"
    result = run(code, {**ENV, "SITE_HOST": "localhost"})
    assert result.returncode == 0, result.stderr
