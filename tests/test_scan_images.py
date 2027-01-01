"""The CVEs of the images: what stops the CI, and what it says (.github/scan_images.py)."""

import json
import os
import runpy
import subprocess
from datetime import UTC, date, datetime
from types import SimpleNamespace

import pytest
from django.conf import settings

FOLDER = settings.BASE_DIR / ".github"
scan = SimpleNamespace(**runpy.run_path(str(FOLDER / "scan_images.py")))
TODAY = date(2026, 12, 29)
EXCEPTION = """
[[exception]]
image = "caddy"
packages = ["tool"]
cves = ["CVE-2026-0001"]
until = 2027-01-31
reason = "A real reason, long enough to say something"
"""


def match(cve="CVE-2026-0001", severity="High", state="fixed", related=(), **artifact):
    return {
        "vulnerability": {
            "id": cve,
            "severity": severity,
            "fix": {"state": state, "versions": ["2.0"] if state == "fixed" else []},
        },
        "relatedVulnerabilities": [{"id": name} for name in related],
        "artifact": {"name": "tool", "version": "1.0"} | artifact,
    }


def report(*matches):
    return {"distro": {"name": "alpine"}, "matches": list(matches)}


def judge(*matches, text="", today=TODAY):
    found = scan.findings("caddy", report(*matches))
    return scan.judge(found, scan.exceptions(text, TODAY), today)


@pytest.mark.parametrize("severity", ["Critical", "High"])
def test_a_fix_that_exists_stops_the_ci(severity):
    assert len(judge(match(severity=severity))[1]) == 1


@pytest.mark.parametrize(
    "found",
    [match(severity="Medium"), match(state="not-fixed"), match(state="wont-fix")],
)
def test_the_others_do_not(found):
    assert judge(found)[1] == []


@pytest.mark.parametrize("state", ["unknown", "", None, "new-word"])
@pytest.mark.parametrize("severity", ["Critical", "High", "Unknown", "new-word"])
def test_what_nobody_knows_is_not_the_absence_of_a_fix(state, severity):
    [refused] = judge(match(severity=severity, state=state))[1]
    assert "nobody says if a fix exists" in str(refused)


def test_an_exception_ends():
    excused, refused, unused = judge(match(), text=EXCEPTION)
    assert len(excused) == 1 and not refused and not unused
    assert len(judge(match(), text=EXCEPTION, today=date(2027, 1, 31))[1]) == 0
    assert len(judge(match(), text=EXCEPTION, today=date(2027, 2, 1))[1]) == 1


@pytest.mark.parametrize("other", [{"cve": "CVE-2026-0002"}, {"name": "other"}])
def test_an_exception_is_only_for_what_it_names(other):
    excused, refused, unused = judge(match(**other), text=EXCEPTION)
    assert not excused and len(refused) == 1
    assert unused == [("caddy", "CVE-2026-0001", "tool")]  # told, to be removed


def test_an_exception_of_another_image():
    found = scan.findings("postgres", report(match()))
    assert scan.judge(found, scan.exceptions(EXCEPTION, TODAY), TODAY)[1]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("2027-01-31", "2027-06-30"),  # too far
        ("2027-01-31", '"2027-01-31"'),
        ("until = 2027-01-31", ""),
        ("A real reason, long enough to say something", "later"),
        ('image = "caddy"', ""),
    ],
)
def test_an_exception_that_is_not_complete(before, after):
    with pytest.raises(ValueError, match="expected|at most"):
        scan.exceptions(EXCEPTION.replace(before, after), TODAY)


def test_the_name_of_the_cve_is_preferred():
    [found] = scan.findings("caddy", report(match("GO-2026-1", related=["CVE-2026-0001"])))
    assert found.cve == "CVE-2026-0001"


@pytest.mark.parametrize("wrong", [{}, {"matches": []}, {"distro": {"name": ""}, "matches": []}])
def test_an_image_that_was_not_read_is_not_a_success(wrong):
    with pytest.raises(ValueError, match="not known"):
        scan.findings("caddy", wrong)


def test_everything_urgent_is_displayed(tmp_path, capsys):
    exceptions = tmp_path / "x.toml"
    exceptions.write_text("")
    file = tmp_path / "1.json"
    file.write_text(json.dumps(report(match(state="not-fixed"), match(cve="CVE-2026-0002"))))
    assert scan.main(str(exceptions), f"caddy:2@sha256:ab={file}") == 1
    text = capsys.readouterr().out
    assert "CVE-2026-0001" in text and "no fix yet" in text and "fixed in 2.0" in text


def test_the_exceptions_of_the_project_are_complete():
    text = (FOLDER / "image-cves.toml").read_text()
    names = {image for image, _, _ in scan.exceptions(text, date.today())}  # noqa: DTZ011
    assert names <= {"lifecycleguard", "caddy", "postgres"}


def test_what_is_displayed(tmp_path, capsys):
    """A program that Grype cannot read, and each CVE that stops nothing."""
    file, answer = tmp_path / "exceptions.toml", tmp_path / "report.json"
    unread = '[[not_analyzed]]\nimage = "caddy"\nprogram = "tool"\nreason = "why"\n'
    file.write_text(unread + EXCEPTION.replace("2027-01-31", "2099-01-31"))
    rows = match(), match("CVE-2026-0002", state="wont-fix"), match("CVE-2026-0003", "Low")
    answer.write_text(json.dumps(report(*rows)))
    with pytest.raises(ValueError, match="120 days"):
        scan.main(str(file), f"caddy:2@sha256:0={answer}")
    today = datetime.now(UTC).date()
    file.write_text(unread + EXCEPTION.replace("2027-01-31", str(today)))
    assert scan.main(str(file), f"caddy:2@sha256:0={answer}") == 0
    text = capsys.readouterr().out
    assert "NOT ANALYZED, its CVEs are unknown: tool: why" in text
    assert "   1 Low, fixed" in text and "   1 High, wont-fix" in text
    assert "without a fix yet: 1\n  caddy: High     CVE-2026-0002" in text
    assert "Accepted until a date: 1\n  caddy: High     CVE-2026-0001" in text
    assert "A real reason, long enough" in text


@pytest.mark.parametrize("kind", ["distro-eol", "another-one", None])
def test_an_alert_of_grype_is_never_ignored(kind):
    old = report() | {"alertsByPackage": [{"alerts": [{"type": kind}]}]}
    with pytest.raises(ValueError, match="not all known"):
        scan.findings("caddy", old)


def test_the_same_exception_twice():
    with pytest.raises(ValueError, match="One exception"):
        scan.exceptions(EXCEPTION * 2, TODAY)


FAKE_DOCKER = """#!/bin/sh
echo "$*" >> "$LOG"
case "$*" in *"$FAILS"*) exit 1 ;; esac
case "$1 $*" in
  save*) touch "$3" ;;
  *"db update"*) ;;
  *) echo '{"distro": {"name": "alpine"}, "matches": []}' ;;
esac
"""


@pytest.mark.parametrize("fails", ["nothing", "db update", "save", "scanned/2.tar"])
def test_the_script_stops_at_each_failure(tmp_path, fails):
    (tmp_path / "docker").write_text(FAKE_DOCKER)
    (tmp_path / "docker").chmod(0o755)
    path = f"{tmp_path}:{os.environ['PATH']}"
    variables = os.environ | {"PATH": path, "LOG": str(tmp_path / "log"), "FAILS": fails}
    command = [str(FOLDER / "scan-images.sh"), "caddy:2", "postgres:17"]
    result = subprocess.run(command, env=variables, capture_output=True, text=True, timeout=60)
    assert (result.returncode == 0) == (fails == "nothing"), result.stderr
    if fails == "nothing":
        log = (tmp_path / "log").read_text()
        assert log.count("docker-archive:") == 2 and "db update" in log
        assert "== caddy:2" in result.stdout and "== postgres:17" in result.stdout


def test_the_scanner_exists():
    assert "\n  grype:\n" in (FOLDER / "tools/compose.yaml").read_text()


def test_gosu_is_never_told_as_read():
    found = scan.not_analyzed((FOLDER / "image-cves.toml").read_text())
    assert [text.partition(":")[0] for text in found["postgres"]] == ["gosu"]
