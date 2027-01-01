"""The hook is run by a real `git push`, between two temporary repositories."""

import os
import subprocess

import pytest
from django.conf import settings

HOOKS = settings.BASE_DIR / ".githooks"
TERM = "fictional-corp"


def address(*parts):
    """Built here: written in full, it would block the push of this file."""
    return ".".join(str(part) for part in parts)


PRIVATE = [address(10, 1, 2, 3), address(172, 16, 0, 1), address(172, 31, 255, 255)]
PRIVATE += [address(192, 168, 1, 10), "fd12:3456" + "::1"]


class Repository:
    def __init__(self, path):
        self.path = path
        self.identity = {}
        self.git("init", "-q", "-b", "main")
        self.git("config", "core.hooksPath", str(HOOKS))
        self.terms("# comment\n\n" + TERM + "\n")

    def git(self, *args, ok=True):
        # Without the configuration of the machine, nor the variables of a surrounding hook.
        env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
        env |= {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull}
        for role in ("AUTHOR", "COMMITTER"):
            env |= {f"GIT_{role}_NAME": "Test", f"GIT_{role}_EMAIL": "test@example.com"}
        env |= self.identity
        result = subprocess.run(
            ["git", *args], cwd=self.path, env=env, capture_output=True, text=True, timeout=30
        )
        assert not ok or result.returncode == 0, result.stderr
        return result

    def terms(self, text):
        (self.path / "private").mkdir(exist_ok=True)
        (self.path / "private" / "forbidden-terms.txt").write_text(text, encoding="utf-8")

    def commit(self, files, message="change"):
        for name, content in files.items():
            file = self.path / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(content if isinstance(content, bytes) else content.encode())
            self.git("add", name)
        self.git("commit", "-q", "--allow-empty", "-m", message)

    def push(self, *args):
        return self.git("push", "-q", *(args or ("origin", "main")), ok=False)

    def is_blocked(self, *args):
        result = self.push(*args)
        assert result.returncode == 0 or "Push blocked" in result.stderr, result.stderr
        return result.returncode != 0


@pytest.fixture
def repository(tmp_path):
    subprocess.run(["git", "init", "-q", "--bare", str(tmp_path / "remote")], check=True)
    (tmp_path / "local").mkdir()
    repository = Repository(tmp_path / "local")
    repository.git("remote", "add", "origin", str(tmp_path / "remote"))
    repository.commit({"README.md": "hello\n"})
    return repository


def test_clean_push(repository):
    text = "192.0.2.1 127.0.0.1 8.8.8.8 version 10.11.6-1 " + address(172, 32, 0, 1)
    repository.commit({"a.txt": text + " " + address(110, 1, 2, 3) + " fd00 12:30:45\n"})
    assert not repository.is_blocked()


@pytest.mark.parametrize("text", [TERM, "x" + TERM.upper() + ".example", *PRIVATE])
def test_file_is_blocked(repository, text):
    repository.commit({"docs/a.txt": f"one\nserver={text}:22\n"})
    result = repository.push()
    assert result.returncode != 0 and "Push blocked" in result.stderr
    assert "docs/a.txt, line 2" in result.stderr
    # The output can be copied in a log or a message.
    assert text.lower() not in result.stderr.lower()


@pytest.mark.parametrize("text", [TERM, PRIVATE[0]])
def test_commit_message_is_blocked(repository, text):
    repository.commit({"a.txt": "clean"}, message=f"fix: something\n\nSeen on {text}.")
    result = repository.push()
    assert result.returncode != 0 and "message of commit" in result.stderr


def test_term_removed_by_a_later_commit_is_blocked(repository):
    repository.commit({"a.txt": TERM})
    repository.commit({"a.txt": "clean"})
    assert repository.is_blocked()


def test_file_name_is_blocked(repository):
    repository.push()
    repository.git("mv", "README.md", f"{TERM}.md")  # same content, already published
    repository.git("commit", "-q", "-m", "rename")
    assert repository.is_blocked()


def test_binary_file_is_blocked(repository):
    repository.commit({"a.png": b"\x89PNG\x00\xff" + TERM.encode() + b"\x00"})
    assert repository.is_blocked()


def test_accents_and_case(repository):
    repository.terms("Société Fictive\r\n")
    repository.commit({"a.txt": "la SOCIÉTÉ FICTIVE"})
    assert repository.is_blocked()


def test_merged_branch_is_checked(repository):
    repository.git("switch", "-q", "-c", "side")
    repository.commit({"b.txt": TERM})
    repository.git("switch", "-q", "main")
    repository.commit({"a.txt": "clean"})
    repository.git("merge", "-q", "--no-ff", "-m", "merge", "side")
    assert repository.is_blocked()


def test_branch_and_tag(repository):
    assert not repository.is_blocked()
    assert repository.is_blocked("origin", f"main:refs/heads/{TERM}")
    repository.git("tag", "-a", "v1", "-m", f"for {TERM}")
    assert repository.is_blocked("origin", "v1")


@pytest.mark.parametrize("text", [TERM, TERM.upper(), PRIVATE[0]])
@pytest.mark.parametrize("field", ["NAME", "EMAIL"])
@pytest.mark.parametrize("role", ["AUTHOR", "COMMITTER"])
def test_identity_of_a_commit_is_blocked(repository, role, field, text):
    repository.identity = {f"GIT_{role}_{field}": f"bob@{text}.example"}
    repository.commit({"a.txt": "clean"})
    repository.identity = {}
    repository.commit({"b.txt": "clean"})  # the last commit is not the only one checked
    result = repository.push()
    assert result.returncode != 0 and "Push blocked" in result.stderr
    assert f"- {role.lower()} of commit" in result.stderr
    assert result.stderr.count("  - ") == 1
    assert text.lower() not in result.stderr.lower()


@pytest.mark.parametrize("field", ["NAME", "EMAIL"])
def test_identity_of_a_tagger_is_blocked(repository, field):
    repository.push()
    repository.identity = {f"GIT_COMMITTER_{field}": f"bob@{TERM}.example"}
    repository.git("tag", "-a", "v1", "-m", "clean")
    result = repository.push("origin", "v1")
    assert result.returncode != 0 and "- tagger of tag" in result.stderr
    assert result.stderr.count("  - ") == 1 and TERM not in result.stderr


def test_public_name_and_noreply_address_are_accepted(repository):
    """Even when the private address and the login of the same person are forbidden."""
    repository.terms(f"{TERM}\nzoe.exemple\nzoe.exemple@mail.example\n")
    for role in ("AUTHOR", "COMMITTER"):
        repository.identity[f"GIT_{role}_NAME"] = "Zoé EXEMPLE"
        repository.identity[f"GIT_{role}_EMAIL"] = "1234567+zoeexemple@users.noreply.github.com"
    repository.commit({"a.txt": "clean"})
    repository.git("tag", "-a", "v1", "-m", "clean")
    assert not repository.is_blocked("origin", "main", "v1")
    repository.identity["GIT_AUTHOR_EMAIL"] = "zoe.exemple@mail.example"
    repository.commit({"b.txt": "clean"})
    assert repository.is_blocked()


def test_what_is_already_published_does_not_block(repository):
    repository.commit({"a.txt": "old-term"})
    assert not repository.is_blocked()
    repository.terms("old-term")
    repository.commit({"b.txt": "clean"})
    assert not repository.is_blocked()
    repository.git("switch", "-q", "-c", "other")
    assert not repository.is_blocked("origin", "other")
    assert not repository.is_blocked("origin", "--delete", "other")


def test_missing_list_blocks(repository):
    (repository.path / "private" / "forbidden-terms.txt").unlink()
    result = repository.push()
    assert result.returncode != 0 and "private/forbidden-terms.txt" in result.stderr
    repository.terms("# nothing yet\n")
    assert not repository.is_blocked()


def test_list_is_never_versioned():
    path = "private/forbidden-terms.txt"
    ignored = subprocess.run(["git", "check-ignore", "-q", path], cwd=settings.BASE_DIR)
    assert ignored.returncode == 0


FICTIONAL = "tests/test_addresses.py"


def test_the_fictional_addresses_of_one_test_are_accepted(repository):
    """This test needs addresses that are really private. Only these ones, and only there."""
    content = (settings.BASE_DIR / FICTIONAL).read_text()
    assert PRIVATE[0] in content
    repository.commit({FICTIONAL: content})
    assert not repository.is_blocked()
    repository.commit({"tests/test_other.py": f"x = {PRIVATE[0]!r}\n"})
    assert repository.is_blocked()


@pytest.mark.parametrize(
    "text", [TERM, address(10, 1, 2, 4), address(192, 168, 1, 11), "fd00" + "::9"]
)
def test_anything_else_is_blocked_in_this_test_too(repository, text):
    repository.commit({FICTIONAL: f"{PRIVATE[0]}\n{text}\n"})
    result = repository.push()
    assert result.returncode != 0 and f"{FICTIONAL}, line 2" in result.stderr
