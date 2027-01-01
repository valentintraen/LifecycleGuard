"""A failure is never "absent": programs that are installed but broken, and services that refuse."""

import json
import os
import re
import resource
import shutil
import signal
import stat
import subprocess
import threading
import time
from functools import partial

import pytest

from catalog import commands
from catalog.commands import http_command, read_http
from catalog.detection import State
from catalog.models import Detector
from catalog.services import Probe
from inventory.ssh import Output

from .test_commands import shell, web  # noqa: F401


class LocalSession:
    """Runs the commands of a detector in a real shell of this machine."""

    def __init__(self, path):
        self.path = path

    def run(self, command, **limits):
        return shell(command, PATH=f"{self.path}:/usr/bin:/bin")


@pytest.fixture
def machine(tmp_path):
    folder = tmp_path / "programs"
    folder.mkdir()

    def add(name, text, mode=0o755):
        file = folder / name
        file.write_text(text)
        file.chmod(mode)
        return file

    def detect(target, pattern=""):
        detector = Detector(type="command", target=target, pattern=pattern)
        return Probe(LocalSession(folder)).detect(detector)

    detect.add, detect.folder = add, folder
    return detect


# Commands


@pytest.mark.parametrize(
    "text",
    [
        "#!/no/such/python\nprint('1.2.3')\n",  # its environment was removed
        "#!/bin/sh\nexec no-such-java -jar x --version\n",
        "#!/bin/sh\nno-such-java -version\n",
        "#!/bin/sh\ncat /no/such/settings.conf || exit 1\n",
        "#!/bin/sh\necho 'tool: not found' >&2\nexit 127\n",
        "#!/bin/sh\nexit 0\n",  # asked for its version, it says nothing
    ],
)
@pytest.mark.parametrize("by_path", [False, True])
def test_an_installed_program_that_fails_is_unknown(machine, text, by_path):
    file = machine.add("tool", text)
    result = machine(f"{file if by_path else 'tool'} --version")
    assert result.state == State.UNKNOWN and result.reason


def test_a_link_to_a_program_that_was_removed_is_unknown(machine):
    (machine.folder / "tool").symlink_to("/no/such/folder/tool")
    for target in ("tool --version", f"{machine.folder}/tool --version"):
        assert machine(target).state == State.UNKNOWN


def test_a_program_that_cannot_be_run_is_unknown(machine):
    machine.add("tool", "x", mode=stat.S_IRUSR)
    assert machine("tool --version").state == State.UNKNOWN


@pytest.mark.parametrize(
    "target",
    [
        "no-such-tool --version || tool --version",
        "no-such-tool; tool --version",
        "sh -c 'tool --version'",
        "env tool --version",
        "PATH=/no/such/folder tool --version",
        "PATH=/no/such/folder no-such-tool --version",  # nobody looked in the usual folders
        # The software is not the first word, and nothing says that it is gone.
        "no-such-java -jar tool.jar --version",
        "no-such-python -m tool --version",
        "no-such-python -mtool --version",
        "no-such-php artisan --version",
        "no-such-ruby -e 'puts Tool::VERSION'",
        "no-such-bundle exec tool --version",
        # Its errors are thrown away.
        "tool --version 2>/dev/null | head -1",
        "tool --version 2>/dev/null || true",
        "tool status 2>/dev/null; true",
        "if command -v tool >/dev/null; then tool --version 2>/dev/null | head -1; fi",
        "true && if command -v tool >/dev/null; then tool --version 2>/dev/null || true; fi",
        # The first place is broken, and says nothing.
        "tool --version 2>/dev/null; if [ -e /no/such/file ]; then cat /no/such/file; fi",
        "tool -v 2>/dev/null | head -1; if command -v no-such-tool; then no-such-tool -v; fi",
        "true | if [ -e /no/such/file ]; then cat /no/such/file; fi",
        "if [ -e /no/such/a ]; then echo 1; fi; if [ -e /no/such/b ]; then echo 1; fi",
        # Conditions that are false when the software is broken.
        "if tool --version >/dev/null 2>&1; then tool --version; fi",
        "if command -v no-such-tool || command -v tool --x; then true; fi",
        'if [ "$ID" = other ]; then echo 1; fi',  # never read
        "no-such-perl -r /no/such/tool --version",
        "no-such-python -Imtool --version",
        "no-such-php -f/no/such/tool.php",
        "no-such-java -javaagent:/no/such/tool.jar -version",
        "no-such-node --eval=1 --version",
        "no-such-node --require=tool --version",
        "no-such-php --ri=tool",
        "if command -v no-such-tool; then echo 1; else tool --version 2>/dev/null || true; fi",
        "if false; then echo 1; else tool --version 2>/dev/null || true; fi",
    ],
)
def test_a_command_with_several_parts_is_never_absent(machine, target):
    machine.add("tool", "#!/no/such/python\n")
    assert machine(target).state == State.UNKNOWN


def test_a_file_that_moved_is_unknown(machine):
    """The folder of the software is still there."""
    (machine.folder / "app").mkdir()
    file = machine.folder / "app/version"
    assert machine(f"cat {file}").state == State.UNKNOWN
    file.write_text("")
    assert machine(f"cat {file}").state == State.UNKNOWN
    file.write_text("1.2.3")
    assert machine(f"cat {file}").state == State.PRESENT
    assert machine(f"{machine.folder}/app/bin --version").state == State.UNKNOWN


@pytest.mark.parametrize(
    "target",
    [
        "no-such-tool --version",
        "LANG=C no-such-tool --version",
        "/usr/bin/no-such-tool --version",
        "/no/such/folder/tool --version",
        "cat /no/such/folder/version",
        "cat /etc/no-such-version",
        "no-such-java -jar /no/such/folder/tool.jar --version",
        "if [ -x /no/such/tool ]; then /no/such/tool --version; fi",
        "if [ -x /no/such/tool ]; then /no/such/tool --version 2>/dev/null | head -1; fi",
        '. /etc/os-release && if [ "$ID" = other ]; then echo 1; fi',
        "if [ -x /no/such/tool ]\nthen\n  /no/such/tool --version\nfi",
        "cat /etc/default/no-such-file",
        "//no//such//tool --version",
        "cat /usr/lib/python3/dist-packages/no-such-file",
        "cat /usr/share/doc/no-such-file",
        "if command -v no-such-tool >/dev/null 2>&1; then no-such-tool --version; fi",
        "cat /etc/systemd/system/no-such-tool.service",
        "if test -x '/no/such/tool'; then /no/such/tool --version; fi",
    ],
)
def test_what_is_not_there_is_absent(machine, target):
    assert machine(target).state == State.ABSENT


def test_a_software_without_its_interpreter_is_unknown(machine):
    (machine.folder / "app/lib").mkdir(parents=True)
    file = machine.folder / "app/lib/tool.jar"
    file.write_text("x")
    assert machine(f"no-such-java -jar {file} --version").state == State.UNKNOWN
    assert machine(f"no-such-java --file={file} --version").state == State.UNKNOWN


def test_a_broken_folder_above_the_program_is_unknown(machine):
    """`current` is a link to a release that was removed."""
    app = machine.folder / "app"
    app.mkdir()
    for number in range(2):
        for target in (f"{app}/current/bin/tool --version", f"cat {app}/current/conf/version"):
            assert machine(target).state == State.UNKNOWN, number
        if not number:
            (app / "current").symlink_to("/no/such/release")


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
@pytest.mark.parametrize(
    "test",
    [
        *["command -v broken8>/dev/null", "command -v broken8 >/dev/null 2>&1"],
        *["command -v dangling >/dev/null", "command -v noexec", "[ -e {0}/dangling ]"],
        *["[ -x {0}/noexec ]", "test -r {0}/app/VERSION", "[ -e {0}/locked/tool/VERSION ]"],
    ],
)
def test_a_condition_that_is_false_because_of_a_failure(machine, test):
    for name in ("dangling", "broken8"):
        (machine.folder / name).symlink_to("/no/such/tool")
    machine.add("noexec", "x", mode=0o644)
    (machine.folder / "app").mkdir()
    machine.add("app/VERSION", "1.2.3", mode=0)
    (machine.folder / "locked").mkdir(mode=0)
    target = f"if {test.format(machine.folder)}; then echo 1.2.3; fi"
    assert machine(target).state == State.UNKNOWN
    (machine.folder / "locked").chmod(0o755)


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_a_shared_folder_that_cannot_be_read_is_unknown(machine, monkeypatch):
    """`/root` for an ordinary account: nobody knows what it contains."""
    locked = machine.folder / "root"
    locked.mkdir(mode=0)
    monkeypatch.setattr(commands, "_SHARED_FOLDER", re.compile(".*"))
    assert machine(f"no-such-java -jar {locked}/tool/tool.jar").state == State.UNKNOWN
    locked.chmod(0o755)
    assert machine(f"no-such-java -jar {locked}/tool/tool.jar").state == State.ABSENT


def test_a_shared_folder_that_is_a_broken_link_is_unknown(machine, monkeypatch):
    """`/opt` on a disk that is not mounted."""
    (machine.folder / "opt").symlink_to("/no/such/disk")
    monkeypatch.setattr(commands, "_SHARED_FOLDER", re.compile(".*"))
    for target in ("{0}/opt/tool/bin/tool -v", "if [ -e {0}/opt/tool/V ]; then echo 1; fi"):
        assert machine(target.format(machine.folder)).state == State.UNKNOWN


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads everything")
def test_a_folder_of_the_path_that_cannot_be_read_is_unknown(machine):
    assert machine("no-such-tool -v").state == State.ABSENT
    machine.folder.chmod(0)
    assert machine("no-such-tool -v").state == State.UNKNOWN
    machine.folder.chmod(0o755)


def test_a_system_that_is_not_named_is_unknown(machine):
    file = machine.add("os-release", "VERSION_ID=1\n")
    target = f'. {file} && if [ "$ID" = other ]; then echo "$VERSION_ID"; fi'
    assert machine(target).state == State.UNKNOWN
    file.write_text("ID=mine\nVERSION_ID=1\n")
    assert machine(target).state == State.ABSENT


def test_a_silent_program_is_unknown(machine):
    machine.add("silent", "#!/bin/sh\nexit 0\n")
    for target in ("silent status", "silent", "silent --ver"):
        assert machine(target).state == State.UNKNOWN


def test_a_list_of_packages_can_be_empty(machine):
    """A question to the database of the packages: no answer is an answer."""
    target = "rpm -qa --qf '%{VERSION}' tool"
    assert commands.read_command(Output(0, "", ""), target, "").state == State.ABSENT
    assert commands.subjects_of(target) == ["rpm"]
    assert commands.read_command(Output(0, "", ""), f"{target} | head", "").state == State.UNKNOWN


def test_no_answer_about_the_program_is_unknown():
    """The second command is only sent when the first one looks like an absence."""

    class Broken(LocalSession):
        asked = []

        def run(self, command, **limits):
            self.asked.append(command)
            if len(self.asked) == 1:
                return Output(127, "", "sh: 1: tool: not found")
            return Output(1, "", "")

    detector = Detector(type="command", target="tool --version")
    assert Probe(Broken("")).detect(detector).state == State.UNKNOWN
    assert len(Broken.asked) == 2


@pytest.mark.parametrize("kind", ["link", "mode"])
def test_a_broken_docker_is_not_absent(tmp_path, kind):
    file = tmp_path / "docker"
    if kind == "link":
        file.symlink_to("/no/such/docker")
    else:
        file.write_text("x")
        file.chmod(0o600)
    for name in ("sh", "timeout"):
        (tmp_path / name).symlink_to(shutil.which(name))
    command = commands.list_containers_command(False)
    for name in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        command = command.replace(f":{name}", "")  # the real one of this machine
    assert "docker" in command
    output = shell(command.replace("/usr", "/no").replace("/snap", "/no"), PATH=str(tmp_path))
    assert commands.read_containers(output).state == State.UNKNOWN


# HTTP


@pytest.mark.parametrize(
    "code", [200, 204, 400, 405, 406, 407, 408, 409, 410, 418, 421, 423, 426, 451, 499]
)
def test_an_answer_without_a_version_is_unknown(web, code):  # noqa: F811
    url = f"{web}/{code}"
    result = read_http(shell(http_command(url)), url, "X-Jenkins: (.+)")
    assert result.state == State.UNKNOWN and result.reason


def test_a_stopped_service_is_unknown():
    url = "http://127.0.0.1:1/"
    result = read_http(shell(http_command(url)), url, "x")
    assert result.state == State.UNKNOWN and "refused" in result.reason


# Slow expressions


SLOW = r"^(a+)+$"


def test_a_slow_expression_is_stopped_and_unknown(machine):
    start = time.monotonic()
    result = machine(f"echo {'a' * 40}b", SLOW)
    assert result.state == State.UNKNOWN and "too much time" in result.reason
    assert time.monotonic() - start < 15
    assert machine("echo 1.2.3", r"(\d.+)").found[0].version == "1.2.3"  # the next one works


def test_a_slow_expression_never_stops_the_other_threads():
    ticks, stop = [], threading.Event()

    def tick():
        while not stop.wait(0.02):
            ticks.append(time.monotonic())

    thread = threading.Thread(target=tick)
    thread.start()
    try:
        with pytest.raises(Exception, match="too much time"):
            commands.find_version(SLOW, "a" * 40 + "b")
    finally:
        stop.set()
        thread.join()
    assert max(b - a for a, b in zip(ticks, ticks[1:], strict=False)) < 0.5


def test_every_detector_stops_a_slow_expression():
    text = "a" * 40 + "b"

    class Session:
        def run(self, command, **limits):
            if "docker ps" in command:
                return Output(0, f"{'c' * 64}\ttool:{text}\t{text}\t1\n")
            return Output(0, f"HTTP/1.1 200 OK\r\n\r\n{text}\n200")

    for type_, target in (("docker", "tool"), ("http", "http://localhost")):
        result = Probe(Session()).detect(Detector(type=type_, target=target, pattern=SLOW))
        assert result.state == State.UNKNOWN and "too much time" in result.reason


def test_the_search_receives_no_secret(monkeypatch):
    monkeypatch.setitem(os.environ, "ENCRYPTION_KEY", "fictional-key")
    from catalog import expressions

    expressions.stop()
    assert commands.find_version("", "tool 1.2.3") == "1.2.3"
    with open(f"/proc/{expressions.process_id()}/environ") as file:
        assert "fictional-key" not in file.read()


def test_a_search_without_its_parent_ends(monkeypatch):
    """The worker was killed in the middle of a search: nobody is left to stop it."""
    from catalog import expressions

    expressions.stop()
    process = expressions._running()
    monkeypatch.setattr(expressions, "_process", None)  # forgotten
    process.stdin.write(json.dumps([SLOW, "a" * 60 + "b"]).encode() + b"\n")
    process.stdin.flush()
    assert process.wait(20) == -signal.SIGXCPU


def test_a_limit_that_the_administrator_set_is_kept(monkeypatch):
    from catalog import expressions

    popen, limits = subprocess.Popen, (900, 1000)

    def limited_popen(command, **options):
        set_limit = partial(resource.setrlimit, resource.RLIMIT_CPU, limits)
        return popen(command, preexec_fn=set_limit, **options)  # noqa: PLW1509

    expressions.stop()
    monkeypatch.setattr(expressions.subprocess, "Popen", limited_popen)
    assert expressions.search("a", "a") == ["a"]
    monkeypatch.undo()
    expressions.stop()
