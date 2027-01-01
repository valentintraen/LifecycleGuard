"""Each row of the detection table in docs/architecture.md, with the real commands in a real shell.

Docker is replaced by a script; curl calls a web server on this machine.
"""

import http.server
import json
import os
import shlex
import shutil
import subprocess
import threading
import time

import pytest
from django.conf import settings

from catalog import commands
from catalog.commands import (
    SCRIPT,
    Container,
    container_command,
    container_version,
    find_version,
    http_command,
    image_matches,
    limited,
    list_containers_command,
    needs_command,
    read_command,
    read_container_command,
    read_containers,
    read_docker,
    read_http,
    split_image,
)
from catalog.detection import Detection, State
from catalog.loader import parse
from inventory.ssh import Output

A, B = "a" * 64, "b" * 64


def shell(command, **env):
    result = subprocess.run(
        ["sh", "-c", command], capture_output=True, text=True, timeout=30, env={**os.environ, **env}
    )
    return Output(result.returncode, result.stdout, result.stderr)


def detect(command, pattern=""):
    """As catalog.services.Probe: see tests/test_absence.py."""
    output = shell(limited(command))
    question = commands.question(output, command)
    missing = question is not None and commands.is_missing(shell(question))
    return read_command(output, command, pattern, missing)


# Versions


@pytest.mark.parametrize(
    ("pattern", "text", "version"),
    [
        ("", "nginx version: nginx/1.22.1", "1.22.1"),
        ("", "git version 2.39.5 (x 1.0)", "2.39.5"),
        ("", "version 7", None),
        (r"v(\d+)", "version v7", "7"),
        (r"^X-Jenkins: (.+)$", "Server: x\nX-Jenkins: 2.4 \n", "2.4"),
        (r"a(\d)?|b(\d)", "b2", "2"),
        (r"(.*)", "", None),
        (r".+", "x" * 101, None),
        (r".+", "1.0\x1b[31m", None),
        (r"end", "x" * 10_000 + "end", None),
    ],
)
def test_find_version(pattern, text, version):
    assert find_version(pattern, text) == version


# Command


@pytest.mark.parametrize(
    "command", ["echo 'Tool 1.2.3'", "echo 'Tool 1.2.3' >&2", "echo 1.2.3; exit 3"]
)
def test_command_present(command):
    [found] = detect(command).found
    assert (found.name, found.version) == (command, "1.2.3")


@pytest.mark.parametrize(
    "command",
    [
        "no-such-command --version",
        "/no/such/file -v",
        "cat /no/such/file",
        "if [ -e /no/such/file ]; then echo 1; fi",
    ],
)
def test_command_absent(command):
    assert detect(command).state == State.ABSENT


@pytest.mark.parametrize(
    "command",
    [
        "/etc/passwd",  # permission denied
        "echo 'no number'",
        "echo 'failed: 1.2.3' >&2; exit 2",
        "exit 1",  # says nothing about the reason
        "echo x | grep y",
        "exit 2",
        "kill -9 $$",
        "echo 'error while loading shared libraries: No such file or directory' >&2; exit 127",
        "echo 'sudo: a password is required' >&2; exit 1",
        "echo 'Traceback' >&2; cat /no/such/file",
    ],
)
def test_command_unknown(command):
    result = detect(command)
    assert result.state == State.UNKNOWN and result.reason


def test_what_sudo_does_not_find_is_not_absent():
    """It only looks in its own folders."""
    output = Output(1, "", "sudo: apache2: command not found\n")
    assert read_command(output, "sudo -n apache2 -v", "").state == State.UNKNOWN


def test_stuck_command_is_stopped_on_the_server(monkeypatch, tmp_path):
    script = commands._WRAPPER.replace("-k 2 15", "-k 0.2 0.3")
    assert script != commands._WRAPPER
    monkeypatch.setattr(commands, "_WRAPPER", script)
    start = time.monotonic()
    # Ignores the first signal, and would write a file if it survived.
    result = detect(f"trap '' TERM; sleep 1.5; sleep 1.5; touch {tmp_path}/survived")
    assert time.monotonic() - start < 3
    assert result.state == State.UNKNOWN
    time.sleep(0.5)
    assert not (tmp_path / "survived").exists()


def test_command_waiting_for_input_ends_at_once():
    assert "Nothing was answered" in detect("cat").reason


def test_server_without_timeout(tmp_path):
    (tmp_path / "sh").symlink_to("/bin/sh")
    output = shell(limited("echo 1.2.3"), PATH=str(tmp_path))
    assert output.exit_status == 125
    assert read_command(output, "x", "").state == State.UNKNOWN


def test_system_directories_are_searched():
    assert "/usr/sbin" in shell(limited("echo $PATH"), PATH="/usr/bin:/bin").text


@pytest.mark.parametrize(
    "output", [Output(timed_out=True), Output(), Output(text="x", is_truncated=True)]
)
def test_interrupted_output_is_unknown(output):
    assert read_command(output, "x", "").state == State.UNKNOWN
    assert read_containers(output).state == State.UNKNOWN
    assert read_http(output, "http://localhost", "x").state == State.UNKNOWN


# Docker


@pytest.mark.parametrize(
    ("image", "expected"),
    [
        ("n8nio/n8n:1.70.2", ("n8nio/n8n", "1.70.2")),
        ("postgres", ("postgres", "")),
        ("example.com:5000/app", ("example.com:5000/app", "")),
        ("example.com:5000/app:2@sha256:" + A, ("example.com:5000/app", "2")),
        ("sha256:" + A, ("", "")),
        ("a1b2c3d4e5f6", ("", "")),
    ],
)
def test_split_image(image, expected):
    assert split_image(image) == expected


def test_image_matches():
    assert image_matches("n8nio/n8n", "n8n") and image_matches("example.com/n8nio/n8n", "n8nio/n8n")
    assert image_matches("elastic/elasticsearch", "elastic*")
    assert not image_matches("prom/postgres-exporter", "postgres")


@pytest.mark.parametrize(
    ("tag", "label", "pattern", "version"),
    [
        ("1.70.2", "9.9", "", "1.70.2"),
        ("v2.11.3-alpine", "", "", "2.11.3"),
        ("latest", "1.70.2", "", "1.70.2"),
        ("16-alpine", "16.4", "", "16.4"),
        ("16-alpine", "", "", None),
        ("latest", "", "", None),
        ("pg16", "", "", None),
        ("pg16", "", r"pg(\d+)", "16"),
        ("sha-1234567", "", "", None),
        ("php8.3-apache", "", "", None),
        ("php8.3-apache", "6.8.1", "", "6.8.1"),
        ("6.8.1-php8.3-apache", "", "", "6.8.1"),
        ("latest-python3.12", "", "", None),
        ("slim-2.9.1-python3.12", "", "", "2.9.1"),
        ("scala_2.12-java17", "", "", None),
        ("stable-alpine3.20", "", "", None),
        ("alpine-3.20", "", "", None),
        ("release-1.2.3", "", "", "1.2.3"),
    ],
)
def test_container_version(tag, label, pattern, version):
    assert container_version(Container(A, "x", tag, label), pattern) == version


def printed(rows):
    """A command that prints what the script prints for (id, image, label, image id, runs)."""
    lines = [
        "\t".join([id_, json.dumps(image), json.dumps(label), number, json.dumps(runs)])
        for id_, image, label, number, runs in rows
    ]
    text = "\n".join(["lifecycleguard-containers 1", *lines, "end"])
    return f"printf '%s\\n' {shlex.quote(text)}"


@pytest.fixture
def docker(tmp_path):
    """A `docker` command that knows two containers. Return what a detector finds."""

    def install(script=None, *, sudo=False):
        default = f"""
case "$1 $2" in
  "ps -q"|"ps -aq") printf '{A}\\n{B}\\n';;
  "inspect --format")
    case "$3" in *Labels*)
      printf '{A}\\tpgvector/pgvector:pg16\\t<no value>\\t1\\n'
      printf '{B}\\t$(touch x);`id`:1.2\\t3.4\\t2\\n';;
    *) case "$4" in {A}) echo pgvector/pgvector:pg16;; *) echo '$(touch x);`id`:1.2';; esac;; esac;;
  "exec {A}") shift 2; [ "$*" = "postgres --version" ] && echo 'postgres (PostgreSQL) 16.4';;
  *) echo "unexpected: $*" >&2; exit 9;;
esac
"""
        if sudo:
            rows = [
                (A, "pgvector/pgvector:pg16", "", "1", True),
                (B, "$(touch x);`id`:1.2", "3.4", "2", True),
            ]
            default = f"""
case "$1" in
  {SCRIPT}) {printed(rows)};;
  docker) shift; [ "$1 $2" = "exec {A}" ] && shift 2 && [ "$*" = "postgres --version" ] &&
    echo 'postgres (PostgreSQL) 16.4';;
  *) echo "unexpected: $*" >&2; exit 9;;
esac
"""
        name = tmp_path / ("sudo" if sudo else "docker")
        name.write_text("#!/bin/sh\n" + ("shift\n" if sudo else "") + (script or default))
        name.chmod(0o755)
        if sudo:
            (tmp_path / "docker").write_text("#!/bin/sh\necho 'only with sudo' >&2; exit 9\n")
            (tmp_path / "docker").chmod(0o755)
        env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}

        def run(image, pattern="", command=""):
            output = shell(list_containers_command(sudo), **env)
            containers = read_containers(output, sudo)
            if isinstance(containers, Detection):
                return containers
            versions = {}
            if command:
                output = shell(container_command(image, command, sudo), **env)
                versions = read_container_command(output, pattern)
            output = shell(list_containers_command(sudo, every=True), **env)
            every = read_containers(output, sudo, every=True)
            return read_docker(containers, image, pattern, versions, every)

        return run

    return install


@pytest.mark.parametrize("sudo", [False, True])
def test_docker_present(docker, sudo, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    run = docker(sudo=sudo)
    [found] = run("pgvector", command="postgres --version").found
    assert (found.name, found.version, found.full_version) == ("pgvector/pgvector", "16.4", "16.4")
    [found] = run("*id*").found
    assert found.version == "1.2"
    assert not (tmp_path / "x").exists()  # the name of an image is never executed


STOPPED = """
case "$1 $2" in
  "ps -q") [ -z "$RUNNING" ] || printf '{A}\\n';;
  "ps -aq") {every};;
  "inspect --format")
    shift 3
    for id; do case $id in
      {A}) printf '{A}\\tteam/tool:2.0\\t<no value>\\tsha256:2\\n';;
      {B}) printf '{B}\\t{image}\\t<no value>\\t{id}\\n';;
    esac; done;;
  *) exit 9;;
esac
"""


def stopped(every="printf '{B}\\n'", image="team/tool:1.0", running="", id_="sha256:1"):
    script = STOPPED.replace("{every}", every).replace("{image}", image)
    script = script.replace("{id}", id_)
    script = script.replace("{A}", A).replace("{B}", B)
    return f"RUNNING={running}\n{script}"


@pytest.mark.parametrize("sudo", [False, True])
def test_a_stopped_container_is_unknown(docker, sudo):
    """The software is still on the server, with its CVEs once it is started again."""
    script = printed([(B, "team/tool:1.0", "", "sha256:1", False)]) if sudo else stopped()
    run = docker(script, sudo=sudo)
    assert run("tool").state == State.UNKNOWN and "stopped" in run("tool").reason
    assert run("other").state == State.ABSENT


def test_no_container_even_stopped_is_absent(docker):
    assert docker(stopped("true"))("tool").state == State.ABSENT


def test_stopped_containers_that_cannot_be_listed_are_unknown(docker):
    """Whatever the reason: only the list of those that run is read."""
    result = docker(stopped("echo 'a password is required' >&2; exit 1"))("tool")
    assert result.state == State.UNKNOWN and "docker ps -aq" in result.reason
    # What runs is known, but another version can be stopped.
    result = docker(stopped("exit 1", running="1"))("tool")
    assert result.state == State.UNKNOWN and [row.version for row in result.found] == ["2.0"]


def test_a_stopped_container_without_a_name_is_unknown(docker):
    assert docker(stopped(image="sha256:" + "c" * 64))("tool").state == State.UNKNOWN


def test_a_version_that_runs_beside_one_that_is_stopped(docker):
    both = f"printf '{A}\\n{B}\\n'"
    result = docker(stopped(both, running="1"))("tool")
    assert result.state == State.UNKNOWN and [row.version for row in result.found] == ["2.0"]
    # The same image twice: nothing else has to be known.
    options = {"image": "team/tool:2.0", "running": "1"}
    same = docker(stopped(both, id_="sha256:2", **options))("tool")
    assert same.state == State.PRESENT and len(same.found) == 1
    # The same name, such as `latest`, for the former image.
    assert docker(stopped(both, id_="sha256:1", **options))("tool").state == State.UNKNOWN
    renamed = docker(stopped(both, image="team/tool:1.0", id_="sha256:2", running="1"))
    assert renamed("tool").state == State.UNKNOWN
    assert docker(stopped(both, id_="", **options))("tool").state == State.UNKNOWN
    alone = docker(stopped(f"printf '{A}\\n'", running="1"))("tool")
    assert alone.state == State.PRESENT


def test_single_number_in_the_tag_is_the_last_resort():
    containers = [Container(A, "postgres", "16-alpine", "")]
    assert needs_command(containers, "postgres", "")
    assert read_docker(containers, "postgres", "", {}, containers).found[0].version == "16"
    assert (
        read_docker(containers, "postgres", "", {A: "16.4"}, containers).found[0].version == "16.4"
    )
    assert not needs_command([Container(A, "postgres", "16.4", "")], "postgres", "")
    # Java 21 on Alpine 3.20
    containers = [Container(A, "amazoncorretto", "21-alpine3.20", "")]
    assert read_docker(containers, "amazoncorretto", "", {}, containers).found[0].version == "21"


def test_docker_absent(docker):
    assert docker()("n8n").state == State.ABSENT
    assert docker('[ "$1" = ps ]')("n8n").state == State.ABSENT  # no container


@pytest.mark.parametrize("sudo", [False, True])
def test_docker_is_not_installed(tmp_path, sudo):
    """With sudo, the script says it, and the account sees none either."""
    command = list_containers_command(sudo).replace("/usr", str(tmp_path)).replace("/snap", "/x")
    (tmp_path / "sh").symlink_to("/bin/sh")
    (tmp_path / "timeout").symlink_to(shutil.which("timeout"))
    (tmp_path / "sudo").write_text("#!/bin/sh\nexit 3")
    (tmp_path / "sudo").chmod(0o755)
    assert read_containers(shell(command, PATH=str(tmp_path)), sudo).state == State.ABSENT
    # In a folder that only an administrator uses: it is installed.
    (tmp_path / "local/sbin").mkdir(parents=True)
    (tmp_path / "local/sbin/docker").write_text("#!/bin/sh\necho 'docker: not found' >&2; exit 1")
    (tmp_path / "local/sbin/docker").chmod(0o755)
    assert read_containers(shell(command, PATH=str(tmp_path)), sudo).state == State.UNKNOWN


@pytest.mark.parametrize(
    "errors",
    [
        "sh: 1: docker: not found\n",
        "sudo: docker: command not found\n",
        "sh: 1: sudo: not found\n",
        "bash: line 1: sudo: command not found\n",
        "env: ‘sudo’: No such file or directory\n",
        "sudo: a password is required\n",
    ],
)
@pytest.mark.parametrize("status", [1, 127])
def test_docker_that_is_installed_is_never_absent(status, errors):
    output = Output(status, "", errors)
    assert read_containers(output).state == State.UNKNOWN
    assert read_containers(output, use_sudo=True).state == State.UNKNOWN
    if "sudo" in errors:
        assert read_command(output, "tool", "(.+)").state == State.UNKNOWN


@pytest.mark.parametrize(
    "script",
    [
        "echo 'permission denied while trying to connect to the Docker daemon socket' >&2; exit 1",
        "echo 'Cannot connect to the Docker daemon at unix:///x. Is it running?' >&2; exit 1",
        f'[ "$1" = ps ] && echo {A} || exit 1',  # a container stopped meanwhile
        f'[ "$1" = ps ] && echo {A} || echo unexpected',
        f"[ \"$1\" = ps ] && echo {A} || printf '{A}\\tsha256:{B}\\t\\n'",
    ],
)
def test_docker_unknown(docker, script):
    assert docker(script)("n8n").state == State.UNKNOWN


@pytest.mark.parametrize("command", ["", "false", "echo no-number"])
def test_docker_without_version_is_unknown(docker, command):
    assert docker()("pgvector", command=command).state == State.UNKNOWN


# HTTP


@pytest.fixture
def web():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(int(self.path.rsplit("/", 1)[1]))
            self.send_header("X-Tool", "2.492.1")
            self.end_headers()
            self.wfile.write(b"9.9.1.69595" if "body" in self.path else b"<html>")

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def request(url, pattern):
    return read_http(shell(http_command(url)), url, pattern)


def test_http_present(web):
    assert request(f"{web}/403", r"^X-Tool: (.+)$").found[0].version == "2.492.1"
    # The software is identified, whatever the page.
    assert request(f"{web}/302", r"^X-Tool: (.+)$").state == State.PRESENT
    assert request(f"{web}/body/200", r"^(\d+(?:\.\d+)+)$").found[0].version == "9.9.1.69595"


def test_the_version_of_the_protocol_is_not_one_of_the_software(web):
    assert request(f"{web}/200", r"^HTTP/(\d\.\d)").state == State.UNKNOWN


def test_http_unknown(web):
    for code in (301, 302, 307, 308, 401, 403, 404, 429, 500, 503):
        assert request(f"{web}/{code}", "X-Jenkins: (.+)").state == State.UNKNOWN
    assert request(f"{web}/503", r"^X-Tool: (.+)$").state == State.UNKNOWN
    url = "http://example.com"
    for output in (
        Output(127, "", "sh: 1: curl: not found"),  # says nothing about the service
        Output(28, "", "curl: (28) Operation timed out"),
        Output(7, "", "curl: (7) Couldn't connect to server"),
        Output(0, "", ""),
    ):
        assert read_http(output, url, "x").state == State.UNKNOWN


def test_http_version_beyond_the_searched_text_is_unknown():
    def response(size):
        head = "HTTP/1.1 200 OK\r\nServer: x\r\n\r\n"
        return Output(0, head + "x" * size + "\n200")

    url = "http://localhost"
    assert "does not match" in read_http(response(9_000), url, "version (.+)").reason
    assert "in the first" in read_http(response(10_000), url, "version (.+)").reason
    assert read_http(response(10_000), url, "Server: (.+)").state == State.PRESENT


def test_address_is_never_executed(tmp_path):
    shell(http_command(f"http://127.0.0.1:1/';touch {tmp_path}/x;'$(touch {tmp_path}/y)"))
    assert not list(tmp_path.iterdir())


# Starter catalog


@pytest.mark.parametrize("name", ["debian", "ubuntu", "rhel", "rocky_linux", "almalinux"])
def test_system_components_are_absent_from_another_system(name, tmp_path):
    """They must reach a conclusion everywhere, and not only on their own system."""
    [detector] = parse((settings.BASE_DIR / "catalog" / "starter.toml").read_text())[name].detectors
    ids = {"rocky_linux": "rocky"}
    release = tmp_path / "os-release"

    def state():
        command = detector.target.replace("/etc/os-release", str(release))
        assert command != detector.target
        return detect(command, detector.pattern).state

    release.write_text(f'ID={ids.get(name, name)}\nVERSION_ID="9.4"\n')
    assert state() == State.PRESENT
    release.write_text('ID=other\nVERSION_ID="9.4"\n')
    assert state() == State.ABSENT
    release.unlink()
    assert state() == State.UNKNOWN


COMMANDS = {
    row.target
    for file in ("starter.toml", "products.toml")
    for item in parse((settings.BASE_DIR / "catalog" / file).read_text()).values()
    for row in item.detectors
    if row.type == "command"
}


@pytest.mark.parametrize("command", sorted(COMMANDS - {"uname -v; uname -r"}))
def test_every_command_of_the_catalog_can_say_absent(command, tmp_path):
    """Or else it would be unknown for ever on the servers that do not have this software."""
    release = tmp_path / "os-release"
    release.write_text('ID=other\nNAME="Other"\nVERSION_ID=1\n')
    command = command.replace("/etc/os-release", str(release))
    if "os-release" in command:
        assert detect(command).state == State.ABSENT
        for name in ("ID", "NAME"):
            release.write_text("VERSION_ID=1\n")  # the system is not named
            assert detect(command).state == State.UNKNOWN, name
        return
    kind = "No such file or directory" if command.startswith("cat ") else "not found"
    status = 1 if command.startswith("cat ") else 127
    output = Output(status, "", f"sh: 1: x: {kind}")
    assert commands.question(output, command)


@pytest.mark.parametrize("system", ["CentOS Linux", "CentOS Stream"])
def test_a_condition_about_two_values_of_the_system(system, tmp_path):
    release = tmp_path / "os-release"
    release.write_text('ID=centos\nNAME="CentOS Linux"\nVERSION_ID=9\n')
    target = (
        f'''. {release} && if [ "$ID" = centos ] && [ "$NAME" = "{system}" ]; then echo 9; fi'''
    )
    expected = State.PRESENT if system == "CentOS Linux" else State.ABSENT
    assert detect(target, r"\d").state == expected
    release.write_text("ID=centos\n")  # without NAME
    assert detect(target, r"\d").state == State.UNKNOWN
