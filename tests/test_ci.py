"""What the CI runs for a change: a useful job is never left out."""

import os
import re
import subprocess

import pytest
from django.conf import settings

SCRIPT = settings.BASE_DIR / ".github/scope.sh"
WORKFLOW = (settings.BASE_DIR / ".github/workflows/ci.yml").read_text()


@pytest.fixture
def scope(tmp_path):
    """scope({file: new text, or None to delete it}) for a pull request with these changes."""

    def git(*args):
        author = ("-c", "user.name=x", "-c", "user.email=x@example.com")
        command = ["git", *author, *args]
        # Without the variables of git: they can name another repository.
        env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(command, cwd=tmp_path, env=env, check=True, capture_output=True)

    def do(changes, event="pull_request", is_draft="false"):
        for name, text in changes.items():
            file = tmp_path / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.unlink() if text is None else file.write_text(text)
        git("add", "--all")
        git("commit", "--allow-empty", "-m", "change")
        env = {"PATH": os.environ["PATH"], "GITHUB_EVENT_NAME": event, "IS_DRAFT": is_draft}
        done = subprocess.run([SCRIPT], cwd=tmp_path, env=env, capture_output=True, text=True)
        assert done.returncode == 0, done.stderr
        return done.stdout.strip()

    git("init", "--quiet")
    for name in ("code.py", "docs/a.md", "compose.yaml"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("a long line, the same in each version\n" * 5)
    git("add", "--all")
    git("commit", "-m", "start")
    return do


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"README.md": "x"}, "docs"),
        ({"docs/a.md": "x", "docs/b/c.md": "é"}, "docs"),
        ({"docs/a.md": None}, "docs"),
        ({"docs/a.md": "x", "code.py": "x"}, "all"),
        ({"compose.yaml": None}, "all"),
        ({"docs/run.sh": "x"}, "all"),
        ({"templates/a.md": "x"}, "all"),
        ({"a\nb.md": "x", ".md": "x"}, "all"),
        ({}, "all"),
    ],
)
def test_what_a_change_needs(scope, changes, expected):
    assert scope(changes) == expected


def test_code_that_becomes_documentation(scope):
    text = "a long line, the same in each version\n" * 5
    assert scope({"code.py": None, "docs/code.md": text}) == "all"


def test_draft_and_run_by_hand(scope):
    assert scope({"code.py": "x"}, is_draft="true") == "draft"
    assert scope({"README.md": "x"}, event="workflow_dispatch") == "all"


def test_secrets_and_vulnerabilities_are_always_searched():
    checks = WORKFLOW.partition("  checks:\n")[2].partition("\n  test:\n")[0]
    steps = checks.split("\n      - ")
    assert not any(line.startswith("    if:") for line in checks.splitlines())
    [secrets] = [step for step in steps if "gitleaks" in step]
    [audit] = [step for step in steps if "pip-audit" in step]
    assert "if:" not in secrets and "if: ${{ !cancelled() }}" in audit


def test_a_failure_never_leaves_a_job_out(tmp_path):
    """Without an answer, the step fails; and only "draft" and "docs" leave a job out."""
    [step] = re.findall(r"id: scope\n(?:.*\n)*?        run: \|\n((?:          .*\n)+)", WORKFLOW)
    (tmp_path / ".github").mkdir()
    script = tmp_path / ".github/scope.sh"
    script.write_text("#!/bin/sh\nexit 1\n")
    script.chmod(0o755)
    output = tmp_path / "output"
    env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(output)}
    command = ["bash", "-e", "-c", step]
    assert subprocess.run(command, cwd=tmp_path, env=env, check=False).returncode == 1
    assert not output.exists()

    found = dict(re.findall(r"\n  (\w+):\n    needs: checks\n    if: (.*)\n", WORKFLOW))
    docs = """!contains(fromJSON('["draft", "docs"]'), needs.checks.outputs.scope)"""
    success = "needs.checks.result == 'success'"
    expected = dict.fromkeys(("browser", "update"), docs)
    expected["test"] = "needs.checks.outputs.scope != 'draft'"
    weekly = f"github.event_name == 'schedule' || ({success} && {docs})"
    assert found == {
        name: f"github.event_name != 'schedule' && {rule}" for name, rule in expected.items()
    } | {"image": f"${{{{ !cancelled() && ({weekly}) }}}}"}


def test_the_images_are_scanned_every_week_too():
    job = WORKFLOW.partition("\n  image:\n")[2].partition("\n  update:\n")[0]
    [scan] = [step for step in job.split("\n      - ") if "scan-images.sh" in step]
    assert "if: ${{ !cancelled() }}" in scan and "docker compose config --images" in scan
    [build] = [step for step in job.split("\n      - ") if "compose build" in step]
    assert "if:" not in build and "compose pull --quiet proxy db" in build


def test_a_script_that_cannot_compare(tmp_path):
    """HEAD has no parent here, as with an incomplete copy of the repository."""
    env = {"PATH": os.environ["PATH"], "GITHUB_EVENT_NAME": "pull_request"}
    done = subprocess.run([SCRIPT], cwd=tmp_path, env=env, capture_output=True, text=True)
    assert done.returncode and not done.stdout


def test_nothing_makes_a_check_silent():
    assert not re.search(r"\|\| true|continue-on-error|--exit-code 0|--no-fail", WORKFLOW)
    checks = WORKFLOW.partition("  checks:\n")[2].partition("\n  test:\n")[0]
    # The whole history, for the secrets and for the comparison with `main`.
    assert "fetch-depth: 0" in checks and "git /repo --redact" in checks


ROOT = settings.BASE_DIR
DIGEST = re.compile(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}")


def compose_files():
    found = ROOT.glob("*compose*.y*ml")
    return [path for path in found if path.name != "compose.override.yaml"]  # of the machine


def ci_files():
    """The workflows, the local actions and the tools, whatever their extension."""
    found = [path for path in (ROOT / ".github").rglob("*") if path.suffix in {".yml", ".yaml"}]
    return [path for path in found if path.name != "dependabot.yml"]


def images_of(text):
    """Of a YAML file, on their own line or not."""
    found = re.findall(r"\b(?:image|container)[\"']?:[ ]*([^\s,}]+)", text)
    return [name for name in found if name != "lifecycleguard"]  # built here


def images_of_a_dockerfile(text):
    """`# syntax=` names an image too, and `--mount=…,from=` as well as `COPY --from=`."""
    stages = set(re.findall(r"^FROM .* AS ([\w.-]+)[ ]*$", text, re.M | re.I))
    pattern = r"^FROM (?:--\S+ )*(\S+)|\bfrom=([^\s,]+)|^#\s*syntax\s*=\s*(\S+)"
    found = ["".join(names) for names in re.findall(pattern, text, re.M | re.I)]
    return [name for name in found if name not in stages]


def images():
    """[(file, image)] of everything that an installation or the CI downloads."""
    files = [*compose_files(), *ci_files()]
    found = [(path.name, image) for path in files for image in images_of(path.read_text())]
    for path in ROOT.glob("Dockerfile*"):
        found += [(path.name, image) for image in images_of_a_dockerfile(path.read_text())]
    return found


# An image that `images` cannot see.
HIDDEN_IMAGE = re.compile(r"docker (container |image )?(run|pull|create)\b|docker://")
# The one that the script has just built.
OWN_IMAGE = re.compile(r'docker run [^\n]* "\$COMPOSE_PROJECT_NAME" ')
PINNED_ACTION = re.compile(r"[\w./-]+@[0-9a-f]{40} # v[\d.]+|\./.*")


def actions_of(text):
    return re.findall(r"\buses[\"']?:[ ]*(.*)", text)


def test_every_image_is_named_by_its_digest():
    """A tag can lead to another image tomorrow, and nobody would know."""
    assert len(images()) >= 7
    assert [item for item in images() if not DIGEST.fullmatch(item[1])] == []
    scripts = [*(ROOT / "deploy").glob("*.sh"), *(ROOT / ".github").glob("*.sh"), *ci_files()]
    hidden = [
        path.name for path in scripts if HIDDEN_IMAGE.search(OWN_IMAGE.sub("", path.read_text()))
    ]
    assert hidden == []


def test_every_action_is_named_by_its_commit():
    uses = [text for path in ci_files() for text in actions_of(path.read_text())]
    assert uses and [text for text in uses if not PINNED_ACTION.fullmatch(text)] == []


def test_the_images_and_the_actions_are_seen_in_every_form():
    assert images_of("services:\n  a: { image: redis:latest }\n  b:\n    image: x:1") == [
        "redis:latest",
        "x:1",
    ]
    assert images_of("container: alpine:latest\n") == ["alpine:latest"]
    text = "# syntax=docker/dockerfile:1\nFROM a:1 AS one\nRUN --mount=type=bind,from=b:1,target=/b"
    assert images_of_a_dockerfile(f"{text} x\nCOPY --from=one /a /a\nFROM one") == [
        "docker/dockerfile:1",
        "a:1",
        "b:1",
    ]
    for command in ("docker run x", "docker image pull x", "docker://x"):
        assert HIDDEN_IMAGE.search(command)
    assert not PINNED_ACTION.fullmatch(actions_of("- { uses: actions/checkout@v4 }")[0])


def test_the_ci_has_the_database_of_the_installation():
    """Dependabot changes compose.yaml, and not the services of the workflow."""
    found = {image for _, image in images() if image.startswith("postgres:")}
    assert len(found) == 1


def test_the_rights_of_the_ci():
    """Read the code, and nothing else. No secret, and no code of a fork with rights."""
    for path in (ROOT / ".github/workflows").iterdir():
        text = path.read_text()
        assert text.count("permissions") == 1, path.name
        assert "\npermissions:\n  contents: read\n\n" in text, path.name
    assert "secrets." not in WORKFLOW and "pull_request_target" not in WORKFLOW
    assert WORKFLOW.count("actions/checkout@") == WORKFLOW.count("persist-credentials: false")


def test_when_the_ci_runs():
    events = WORKFLOW.partition("\non:\n")[2].partition("\npermissions:")[0]
    assert "types: [opened, synchronize, reopened, ready_for_review]" in events
    assert "\n  workflow_dispatch:" in events and "cron:" in events
