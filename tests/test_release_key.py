"""deploy/update.sh only trusts the tags signed with the key of the project (OPS-4)."""

import re
import shutil
import subprocess

import pytest
from django.conf import settings

KEYS = settings.BASE_DIR / "deploy/release-keys"


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "project"
    (folder / "deploy").mkdir(parents=True)
    shutil.copy(settings.BASE_DIR / "deploy/update.sh", folder / "deploy")

    def git(*arguments):
        own = ["-c", "user.name=x", "-c", "user.email=x@example.com", "-c", "gpg.format=ssh"]
        return subprocess.run(
            ["git", "-C", folder, *own, *arguments], check=True, capture_output=True, text=True
        ).stdout.strip()

    def key(name):
        path = tmp_path / name
        command = ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", path]
        subprocess.run(command, check=True)
        return path

    def trust(*keys):
        lines = [f'releases namespaces="git" {key.with_suffix(".pub").read_text()}' for key in keys]
        (folder / "deploy/release-keys").write_text("# comment\n" + "".join(lines))

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "x")
    project.git, project.key, project.trust = git, key, trust
    project.sign = lambda key, tag: git("-c", f"user.signingkey={key}", "tag", "-s", "-m", tag, tag)
    return project


@pytest.fixture
def verify(tmp_path):
    def run(tag):
        command = ["bash", "deploy/update.sh", "--verify", tag]
        folder = tmp_path / "project"
        return subprocess.run(command, cwd=folder, capture_output=True, text=True)

    return run


def test_only_the_key_of_the_project(project, verify):
    own, other = project.key("own"), project.key("other")
    project.trust(own)
    project.sign(own, "v1.0.0")
    project.sign(other, "v1.1.0")
    project.git("tag", "v1.2.0")
    project.git("tag", "-m", "x", "v1.3.0")
    project.git("update-ref", "refs/tags/v1.4.0", project.git("rev-parse", "refs/tags/v1.0.0"))
    done = verify("v1.0.0")
    assert done.returncode == 0 and project.git("rev-parse", "HEAD") in done.stdout
    for tag, why in {
        "v1.1.0": "not signed with the key of the project",
        "v1.2.0": "is not signed",
        "v1.3.0": "is not signed",
        "v1.4.0": "the signature of another version",
        "v1.5.0": "does not exist",
        "main": "usage",
    }.items():
        done = verify(tag)
        assert done.returncode == 1 and why in done.stderr, tag


def test_a_tag_that_was_changed_after_its_signature(project, verify):
    own = project.key("own")
    project.trust(own)
    project.sign(own, "v1.0.0")
    first = project.git("rev-parse", "HEAD")
    project.git("commit", "-q", "--allow-empty", "-m", "y")
    text = project.git("cat-file", "tag", "v1.0.0") + "\n"
    text = text.replace(first, project.git("rev-parse", "HEAD"))
    done = subprocess.run(
        ["git", "-C", own.parent / "project", "hash-object", "-t", "tag", "-w", "--stdin"],
        input=text,
        capture_output=True,
        text=True,
        check=True,
    )
    project.git("update-ref", "refs/tags/v1.0.0", done.stdout.strip())
    assert "not signed with the key" in verify("v1.0.0").stderr


def test_the_replacement_of_a_key(project, verify):
    """As docs/release-key.md says: a version signed with the former key brings the new one."""
    former, new = project.key("former"), project.key("new")
    project.trust(former)
    project.sign(former, "v1.1.0")
    project.sign(new, "v1.2.0")
    assert verify("v1.1.0").returncode == 0 and verify("v1.2.0").returncode == 1
    project.trust(former, new)  # what 1.1.0 installs
    assert verify("v1.2.0").returncode == 0
    project.trust(new)  # what 1.2.0 installs
    assert verify("v1.2.0").returncode == 0 and verify("v1.1.0").returncode == 1


def test_a_signature_made_for_something_else(project, verify):
    own = project.key("own")
    project.trust(own)
    keys = own.parent / "project/deploy/release-keys"
    keys.write_text(keys.read_text().replace('"git"', '"file"'))
    project.sign(own, "v1.0.0")
    assert verify("v1.0.0").returncode == 1


def test_without_a_key_nothing_is_installed(project, verify):
    project.sign(project.key("own"), "v1.0.0")
    assert "the key of the project is not here" in verify("v1.0.0").stderr
    project.trust()
    assert "the key of the project is not here" in verify("v1.0.0").stderr


@pytest.fixture
def choose(project, tmp_path):
    """`choose` of the script, with another folder in the place of the official address."""
    source = tmp_path / "source"
    subprocess.run(["git", "clone", "-q", "--bare", tmp_path / "project", source], check=True)
    address = f"url.{source}.insteadOf"
    project.git("config", address, "https://github.com/valentintraen/LifecycleGuard.git")
    project.version = lambda text: (tmp_path / "project/pyproject.toml").write_text(
        f'version = "{text}"\n'
    )

    def release(key, number, code=None):
        """Only at the source, as a real one."""
        project.version(code or number)
        project.git("add", "pyproject.toml")
        project.git("commit", "-q", "--allow-empty", "-m", number)
        project.sign(key, f"v{number}")
        project.git("push", "-q", source, f"v{number}")
        project.git("tag", "-d", f"v{number}")
        project.version("1.0.0")

    def run(name=""):
        code = 'source <(grep -v "^main " deploy/update.sh); set +e; choose "$1"; echo "=$target"'
        return subprocess.run(
            ["bash", "-c", code, "deploy/update.sh", name],
            cwd=tmp_path / "project",
            capture_output=True,
            text=True,
        )

    project.release, project.source = release, source
    return run


def test_what_is_chosen(project, choose):
    own, other = project.key("own"), project.key("other")
    project.trust(own)
    project.release(own, "1.1.0")
    assert choose().stdout.endswith("=v1.1.0\n")
    project.release(own, "1.2.0", code="1.1.0")
    assert "the code of v1.2.0 says that it is v1.1.0" in choose().stderr
    project.release(other, "1.3.0")
    done = choose()
    assert done.returncode == 1 and "v1.3.0 is not signed with the key" in done.stderr
    assert "well signed can be installed" in done.stderr
    project.release(own, "0.9.0")
    assert "v0.9.0 is older than v1.0.0" in choose("v0.9.0").stderr
    assert choose("v1.1.0").stdout.endswith("=v1.1.0\n")


def test_what_was_withdrawn_is_forgotten(project, choose):
    own = project.key("own")
    project.trust(own)
    project.release(own, "1.1.0")
    project.release(own, "8.8.8")
    assert choose().stdout.endswith("=v8.8.8\n")
    subprocess.run(["git", "-C", project.source, "tag", "-d", "v8.8.8"], check=True)
    assert choose().stdout.endswith("=v1.1.0\n")
    assert "does not exist" in choose("v8.8.8").stderr


def test_a_local_tag_changes_nothing(project, choose):
    own = project.key("own")
    project.trust(own)
    project.release(own, "1.1.0")
    project.git("tag", "v1.1.0")
    project.sign(own, "v7.0.0")
    assert choose().stdout.endswith("=v1.1.0\n")


def test_only_public_keys_are_delivered():
    lines = [line for line in KEYS.read_text().splitlines() if not line.startswith("#")]
    for line in lines:
        assert re.fullmatch(r'releases namespaces="git" ssh-ed25519 [A-Za-z0-9+/=]+( .*)?', line)
    assert "PRIVATE" not in KEYS.read_text()


def test_the_fingerprint_of_the_readme_is_the_one_of_the_key(tmp_path):
    lines = [line for line in KEYS.read_text().splitlines() if not line.startswith("#")]
    assert lines
    readme = (settings.BASE_DIR / "README.md").read_text()
    for line in lines:
        (tmp_path / "key").write_text(line.partition('"git" ')[2])
        command = ["ssh-keygen", "-lf", tmp_path / "key"]
        shown = subprocess.run(command, check=True, capture_output=True, text=True).stdout
        assert f"\n{shown.split()[1]}\n" in readme
