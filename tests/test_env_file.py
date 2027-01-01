"""deploy/update.sh adds to .env the passwords that are missing, and nothing else."""

import os
import re
import shutil
import subprocess

import pytest
from django.conf import settings

NAMES = ("APP_DB_PASSWORD", "BACKUP_DB_PASSWORD")


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "deploy").mkdir()
    for name in ("update.sh", "configure.sh"):
        shutil.copy(settings.BASE_DIR / "deploy" / name, tmp_path / "deploy")
    shutil.copy(settings.BASE_DIR / ".env.example", tmp_path)
    return tmp_path


def run(folder, *command):
    return subprocess.run(["bash", *command], cwd=folder, capture_output=True, text=True)


def values(folder):
    return dict(re.findall(r"^(\w+)=(.*)$", (folder / ".env").read_text(), re.M))


def test_a_new_installation_has_everything(folder):
    done = run(folder, "deploy/configure.sh", "guard.example.com")
    found = values(folder)
    secrets = [found[name] for name in ("DB_PASSWORD", *NAMES, "SECRET_KEY", "ENCRYPTION_KEY")]
    assert done.returncode == 0 and len(set(secrets)) == 5 and min(map(len, secrets)) >= 44
    assert not any(secret in done.stdout + done.stderr for secret in secrets)
    assert (folder / ".env").stat().st_mode & 0o777 == 0o600
    former = (folder / ".env").read_text()
    assert run(folder, "deploy/update.sh", "--env").returncode == 0
    assert (folder / ".env").read_text() == former  # nothing is missing


@pytest.mark.parametrize("end", ["", "\n"])
@pytest.mark.parametrize(
    "empty", ["", "APP_DB_PASSWORD=\n", 'APP_DB_PASSWORD=""\n', "#APP_DB_PASSWORD=x\n"]
)
def test_what_is_missing_is_added(folder, end, empty):
    former = f"# mine\nDB_PASSWORD=former\n{empty}SITE_HOST=x{end}"
    (folder / ".env").write_text(former)
    os.chmod(folder / ".env", 0o640)
    before = (folder / ".env").stat()
    done = run(folder, "deploy/update.sh", "--env")
    found, after = values(folder), (folder / ".env").stat()
    assert done.returncode == 0 and found["DB_PASSWORD"] == "former" and found["SITE_HOST"] == "x"
    assert (folder / ".env").read_text().startswith(former)
    assert re.fullmatch("[0-9a-f]{48}", found[NAMES[0]]) and found[NAMES[0]] != found[NAMES[1]]
    assert not any(found[name] in done.stdout + done.stderr for name in NAMES)
    for name in ("st_mode", "st_uid", "st_gid", "st_ino"):
        assert getattr(before, name) == getattr(after, name)


@pytest.mark.parametrize("line", ["{}=mine", "{}='mine'", "export {}=mine", "{} = mine"])
def test_a_value_is_never_replaced(folder, line):
    text = "\n".join(line.format(name) for name in NAMES)
    (folder / ".env").write_text(text)
    assert run(folder, "deploy/update.sh", "--env").returncode == 0
    assert (folder / ".env").read_text() == text


@pytest.mark.skipif(os.geteuid() == 0, reason="root writes everywhere")
def test_a_file_that_cannot_be_written_stops_everything(folder):
    (folder / ".env").write_text("SITE_HOST=x\n")
    os.chmod(folder / ".env", 0o400)
    done = run(folder, "deploy/update.sh", "--env")
    assert done.returncode == 1 and "nothing was changed" in done.stderr
    assert (folder / ".env").read_text() == "SITE_HOST=x\n"


def test_an_update_checks_the_file_before_it_changes_anything():
    text = (settings.BASE_DIR / "deploy/update.sh").read_text()
    body = text.partition("\nupdate() {")[2].partition("\n}\n")[0]
    steps = ["check_env", "confirm ", "complete_env", "deploy/backup.sh", "git checkout"]
    assert [body.index(step) for step in steps] == sorted(body.index(step) for step in steps)
