import os
import re
import subprocess
import sys

import pytest
from django.conf import settings
from django.core.management import CommandError, call_command

from jobs.management.commands import run_worker

COMPOSE = (settings.BASE_DIR / "compose.yaml").read_text()
DOCKERFILE = (settings.BASE_DIR / "Dockerfile").read_text()


def number(pattern, text):
    [value] = re.findall(pattern, text)
    return int(value)


def test_database_accepts_every_connection():
    offered = number(r"max_connections=(\d+)", COMPOSE)
    reserved = 3  # superuser_reserved_connections of PostgreSQL
    web = number(r'"--workers", "(\d+)"', DOCKERFILE) * number(r'"--threads", "(\d+)"', DOCKERFILE)
    worker = run_worker.MAX_THREADS + 2  # the heartbeat, and the actions of the start
    others = 20  # migrations, health checks, backup, an administrator
    assert web + worker + others <= offered - reserved


@pytest.mark.parametrize("value", ["0", "-1", "51", "x"])
def test_worker_refuses_a_wrong_number_of_threads(monkeypatch, value):
    def forbidden(*args, **kwargs):
        raise AssertionError("the worker started")

    monkeypatch.setattr(run_worker.threading, "Thread", forbidden)
    monkeypatch.setenv("WORKER_THREADS", value)
    with pytest.raises(CommandError, match="WORKER_THREADS"):
        call_command("run_worker")
    monkeypatch.delenv("WORKER_THREADS")
    with pytest.raises(CommandError):
        call_command("run_worker", f"--threads={value}")


def test_the_image_has_every_application():
    copied = (settings.BASE_DIR / ".dockerignore").read_text().split()
    own = [name for name in settings.INSTALLED_APPS if (settings.BASE_DIR / name).is_dir()]
    assert "notify" in own
    assert [name for name in own if f"!{name}" not in copied] == []


@pytest.mark.parametrize(("value", "expected"), [("yes", True), ("", False)])
def test_the_stack_is_protected_from_the_webhooks(value, expected):
    """compose.yaml gives to `web` and `worker` the word that the settings expect."""
    [written] = re.findall(r'^    REFUSE_OWN_NETWORKS: "(\w+)"$', COMPOSE, re.M)
    assert written == "yes"
    code = "from config import settings; print(settings.REFUSE_OWN_NETWORKS)"
    variables = os.environ | {"REFUSE_OWN_NETWORKS": value, "DB_HOST": "x"}
    for name in ("DB_NAME", "DB_USER", "DB_PASSWORD", "SECRET_KEY", "SITE_HOST"):
        variables[name] = "x"
    variables["ENCRYPTION_KEY"] = "x" * 43
    command = [sys.executable, "-c", code]
    result = subprocess.run(command, env=variables, capture_output=True, text=True, check=True)
    assert result.stdout.strip() == str(expected)


def services():
    """The text of each service of compose.yaml."""
    text = COMPOSE.partition("\nservices:\n")[2].partition("\nnetworks:\n")[0]
    parts = re.split(r"^  (\w+):\n", text, flags=re.M)[1:]
    return dict(zip(parts[::2], parts[1::2], strict=True))


def test_every_container_is_hardened():
    """Read-only, without rights, with limits. The smoke test checks the real ones."""
    [anchor] = re.findall(r"^x-hardened: &hardened\n((?:  .*\n)+)", COMPOSE, re.M)
    assert "read_only: true" in anchor and "cap_drop: [ALL]" in anchor
    assert "no-new-privileges:true" in anchor
    assert re.search(r"^x-app: &app\n  <<: \*hardened\n", COMPOSE, re.M)
    found = services()
    assert set(found) == {"proxy", "web", "worker", "migrate", "db"}
    for name, text in found.items():
        assert re.search(r"^    <<: (\[)?\*(hardened|app)\b", text, re.M), name
        assert re.search(r"^    mem_limit: \d+[mg]$", text, re.M), name
        assert re.search(r"^    pids_limit: \d+$", text, re.M), name
        for word in ("read_only", "privileged", "security_opt", "cap_drop", "docker.sock"):
            assert word not in text, name
        assert ("cap_add" in text) == (name == "proxy")
    assert "cap_add: [NET_BIND_SERVICE, DAC_OVERRIDE]" in found["proxy"]


def test_the_folder_and_the_password_of_the_backups_are_only_in_the_worker():
    found = services()
    assert [name for name, text in found.items() if ":/backups" in text] == ["worker"]
    assert [name for name, text in found.items() if "BACKUP_DB_PASSWORD" in text] == [
        "worker",
        "migrate",
    ]
    assert "BACKUP_DB_PASSWORD" not in COMPOSE.partition("\nservices:\n")[0]
