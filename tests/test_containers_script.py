"""deploy/lifecycleguard-containers: the only right of `sudo` on the monitored servers (SEC-4)."""

import json
import re
import subprocess

import pytest
from django.conf import settings

from catalog.commands import (
    COMMAND_SECONDS,
    SCRIPT,
    container_command,
    list_containers_command,
    read_container_command,
    read_containers,
)
from catalog.detection import Detection, State
from catalog.services import Probe
from discovery import services as discovery
from inventory.ssh import Output

FILE = settings.BASE_DIR / "deploy/lifecycleguard-containers"
TEXT = FILE.read_text()
GUIDE = (settings.BASE_DIR / "docs/ssh-account.md").read_text()
A, B = "a" * 64, "b" * 64
SECRET = "fictional-password"
VERSION = "org.opencontainers.image.version"
CONTAINERS = [
    {
        "Id": A,
        "Image": f"sha256:{A}",
        "Path": f"/bin/tool --key={SECRET}",
        "Args": [SECRET],
        "State": {"Running": True},
        "Mounts": [{"Source": f"/srv/{SECRET}"}],
        "Config": {
            "Image": "team/tool:1.0",
            "Env": [f"DB_PASSWORD={SECRET}"],
            "Cmd": [SECRET],
            "Labels": {VERSION: "1.0.2", "other": SECRET},
        },
    },
    {
        "Id": B,
        "Image": f"sha256:{B}",
        "State": {"Running": False},
        "Config": {
            "Image": "team/other:2.0",
            "Env": [f"TOKEN={SECRET}"],
            # It tries to add a container, or to end the answer.
            "Labels": {VERSION: f'2"\nend\n{A}\t"x"'},
        },
    },
]
CONTAINERS.append(  # without any label, Docker prints `null`: seen with a real one
    {
        "Id": "c" * 64,
        "Image": f"sha256:{A}",
        "State": {"Running": True},
        "Config": {"Image": "team/bare:3.0", "Env": [SECRET], "Labels": {}},
    }
)
# Knows the few expressions that the script uses, and refuses any other one.
FAKE = f"""#!/usr/bin/python3
import json, os, re, sys
containers = json.loads({json.dumps(json.dumps(CONTAINERS))})
with open(__file__ + ".calls", "a") as file:
    file.write(json.dumps([sys.argv[1:], dict(os.environ)]) + "\\n")
if sys.argv[1:] == ["ps", "-aq", "--no-trunc"]:
    print("\\n".join(row["Id"] for row in containers))
    sys.exit()
assert sys.argv[1:4] == ["container", "inspect", "--format"]
known = {{
    ".Id": lambda row: row["Id"],
    '"\\\\t"': lambda row: "\\t",
    "json .Config.Image": lambda row: json.dumps(row["Config"]["Image"]),
    'json (index .Config.Labels "{VERSION}")':
        lambda row: json.dumps(row["Config"]["Labels"].get("{VERSION}")),
    ".Image": lambda row: row["Image"],
    ".State.Running": lambda row: json.dumps(row["State"]["Running"]),
}}
for id_ in sys.argv[5:]:
    [row] = [row for row in containers if row["Id"] == id_]
    print(re.sub(r"{{{{(.*?)}}}}", lambda match: known[match[1]](row), sys.argv[4]))
"""


@pytest.fixture
def run(tmp_path):
    """Run the real script with another docker, given by its text."""

    def go(docker=FAKE, *arguments, **env):
        fake, script = tmp_path / "docker", tmp_path / "script"
        if docker is not None:
            fake.write_text(docker)
            fake.chmod(0o755)
        script.write_text(TEXT.replace("DOCKER=/usr/bin/docker", f"DOCKER={fake}"))
        script.chmod(0o755)
        done = subprocess.run([script, *arguments], env=env, capture_output=True, text=True)
        go.calls = []
        if (calls := tmp_path / "docker.calls").exists():
            go.calls = [json.loads(line) for line in calls.read_text().splitlines()]
        return Output(done.returncode, done.stdout, done.stderr)

    return go


def test_no_environment_variable_goes_out(run):
    output = run()
    assert output.exit_status == 0 and SECRET not in output.text + output.errors
    every = read_containers(output, use_sudo=True, every=True)
    assert [(row.id, row.repository, row.tag) for row in every] == [
        (A, "team/tool", "1.0"),
        (B, "team/other", "2.0"),
        ("c" * 64, "team/bare", "3.0"),
    ]
    assert every[0].label == "1.0.2" and every[2].label == "" and every[0].image == f"sha256:{A}"
    assert [row.id for row in read_containers(output, use_sudo=True)] == [A, "c" * 64]


def test_only_these_fields_are_asked(run):
    run()
    [_, [inspect, _]] = run.calls
    assert re.findall(r"\.\w[\w.]*\w", inspect[3].replace(VERSION, "")) == [
        *[".Id", ".Config.Image", ".Config.Labels", ".Image", ".State.Running"]
    ]
    assert "{{json .}}" not in TEXT and TEXT.count('"$DOCKER"') == 2


@pytest.mark.parametrize("arguments", [["x"], ["--format", "{{json .Config.Env}}"], [""]])
def test_an_argument_is_refused(run, arguments):
    output = run(FAKE, *arguments)
    assert output.exit_status == 2 and not output.text and not run.calls


def test_nothing_is_inherited(run):
    run(FAKE, DOCKER_HOST="tcp://192.0.2.9", DOCKER_CONFIG="/x", PATH="/x", LD_PRELOAD="", IFS="a")
    assert len(run.calls) == 2
    for _, env in run.calls:
        assert {key: value for key, value in env.items() if key != "LC_CTYPE"} == {
            **{"HOME": "/root", "PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        }


def test_every_program_has_its_complete_path():
    code = "\n".join(line for line in TEXT.splitlines() if not line.lstrip().startswith("#"))
    code = re.sub(r"'[^']*'|\"[^\"]*\"", "''", code)
    words = set(re.findall(r"(?:^|\$\(|\|\| |&& |then |; )\s*([a-z_]+)(?= |$)", code, re.M))
    builtins = {"set", "if", "then", "fi", "echo", "exit", "printf", "ask", "fail"}
    assert words <= builtins, words - builtins
    assert set(re.findall(r"(?<![\w.}])/[\w/]+", code)) == {
        *["/usr/bin/docker", "/usr/bin/env", "/usr/bin/timeout", "/dev/null", "/root"],
        *["/usr/bin", "/bin", "/run/docker", "/var/run/docker"],
    }


def test_the_errors_of_docker_are_not_repeated(run):
    output = run(f"#!/bin/sh\necho '{SECRET}' >&2; exit 1\n")
    assert output.exit_status == 4 and SECRET not in output.errors and not output.text
    assert read_containers(output, use_sudo=True).state == State.UNKNOWN
    # A container that is removed between the two commands
    output = run(f'#!/bin/sh\n[ "$1" = ps ] && echo {A} && exit; echo half; exit 1\n')
    assert output.exit_status == 4 and not output.text


def test_no_container_and_no_docker(run):
    assert read_containers(run("#!/bin/sh\n"), use_sudo=True, every=True) == []


@pytest.mark.parametrize(("has_socket", "status"), [(False, 3), (True, 5)])
def test_docker_somewhere_else_is_never_absent(tmp_path, has_socket, status):
    """In a folder that nobody looks in, only its socket tells that it is there."""
    if has_socket:
        (tmp_path / "docker.sock").touch()
    text = TEXT.replace("DOCKER=/usr/bin/docker", f"DOCKER={tmp_path}/no")
    text = text.replace("/var/run/docker.sock", f"{tmp_path}/none").replace("/run/", f"{tmp_path}/")
    done = subprocess.run(["sh", "-c", text], capture_output=True, text=True)
    assert (done.returncode, done.stdout) == (status, "")
    assert answer("", 5).state == State.UNKNOWN and "not where" in answer("", 5).reason


# What the application understands


def answer(text, status=0, errors="", **fields):
    return read_containers(Output(status, text, errors, **fields), use_sudo=True, every=True)


ROW = f'{A}\t"tool:1"\t""\tsha256:1\ttrue'
FIRST = "lifecycleguard-containers 1"


@pytest.mark.parametrize(
    "text",
    [
        *["", f"{FIRST}\n", f"{FIRST}\n{ROW}\n", f"{ROW}\nend\n", f"end\n{FIRST}\n", "end\n"],
        f"lifecycleguard-containers 2\n{ROW}\nend\n",
        f"{FIRST}\n{ROW}\textra\nend\n",
        f"{FIRST}\n{ROW}\n\nend\n",
        f"{FIRST}\n{ROW.replace('true', 'yes')}\nend\n",
        f"{FIRST}\n{ROW.replace(A, 'x')}\nend\n",
        f"{FIRST}\n{ROW.replace('"tool:1"', 'tool:1')}\nend\n",
        f"{FIRST}\n{ROW.replace('"tool:1"', 'null')}\nend\n",
        f"{FIRST}\n{ROW.replace('""', '[]')}\nend\n",
        f"{FIRST}\n{ROW}\nend\nend of the session\n",
    ],
)
def test_an_answer_that_is_not_whole_is_unknown(text):
    assert answer(f"{FIRST}\n{ROW}\nend\n")[0].repository == "tool"
    assert answer(text).state == State.UNKNOWN


def test_a_cut_answer_is_unknown():
    whole = f"{FIRST}\n{ROW}\nend\n"
    assert answer(whole, is_truncated=True).state == State.UNKNOWN
    assert answer(whole, timed_out=True).state == State.UNKNOWN


@pytest.mark.parametrize(
    ("status", "errors"),
    [
        (1, "sudo: a password is required\n"),
        (1, "sudo: /usr/local/sbin/lifecycleguard-containers: command not found\n"),
        (127, "sh: 1: sudo: not found\n"),
        (126, "Permission denied\n"),
        (2, ""),
        (3, ""),
        (4, ""),
        (5, ""),
    ],
)
def test_without_the_script_everything_is_unknown(status, errors):
    found = answer("", status, errors)
    assert isinstance(found, Detection) and found.state == State.UNKNOWN and found.reason

    class Session:
        def run(self, command, **limits):
            return Output(status, "", errors)

    with pytest.raises(discovery.Unknown):
        discovery._read_containers(Session(), use_sudo=True)


def test_the_reason_is_the_right_one():
    assert "not installed" in answer("", 1).reason and "143" in answer("", 143).reason


def test_a_discovery_has_the_stopped_containers():
    stopped = ROW.replace("true", "false").replace("tool:1", "asleep:1")

    class Session:
        def run(self, command, **limits):
            return Output(0, f"{FIRST}\n{ROW}\n{stopped}\nend\n", "")

    found = discovery._read_containers(Session(), use_sudo=True)
    assert {name for _, name in found.items} == {"tool", "asleep"} and not found.reason


def test_a_command_only_runs_in_the_containers_that_run(tmp_path):
    stopped = ROW.replace("true", "false").replace(A, B)
    (tmp_path / "answer").write_text(f"{FIRST}\n{stopped}\n{ROW}\nend\n")
    sudo = tmp_path / "sudo"
    sudo.write_text(f'#!/bin/sh\n[ "$2" = docker ] && echo "9.9" && exit\ncat {tmp_path}/answer\n')
    sudo.chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin"}
    command = container_command("tool", "tool -v", True)
    done = subprocess.run(["sh", "-c", command], env=env, capture_output=True, text=True)
    assert read_container_command(Output(0, done.stdout, ""), "") == {A: "9.9"}


def test_two_slow_answers_end_before_the_time_limit():
    [after, limit] = map(int, re.findall(r"timeout -k (\d+) (\d+) ", TEXT)[0])
    assert 2 * (after + limit) < COMMAND_SECONDS


def test_an_identifier_is_never_a_pattern(run, tmp_path):
    (tmp_path / "x").touch()
    text = FAKE.replace(
        'print("\\n".join(row["Id"] for row in containers))', f'print("{tmp_path}/*")'
    )
    assert text != FAKE
    run(text)
    assert run.calls[1][0][4:] == [f"{tmp_path}/*"]


def test_the_script_is_asked_once():
    asked = []

    class Session:
        def run(self, command, **limits):
            asked.append(command)
            return Output(0, f"{FIRST}\n{ROW}\nend\n", "")

    probe = Probe(Session(), docker_uses_sudo=True)
    assert len(probe._containers) == len(probe._every_container) == 1
    assert asked == [list_containers_command(True)]
    assert f"sudo -n {SCRIPT};" in asked[0] and "docker ps" not in asked[0]


def test_the_guide_gives_the_exact_right():
    right = f'lifecycleguard ALL=(root) NOPASSWD: {SCRIPT} ""\n'
    assert right in GUIDE and f"-o root -g root -m 755 {FILE.name} {SCRIPT}\n" in GUIDE
    rights = re.findall(r"^.*(?:NOPASSWD|Cmnd_Alias).*$", GUIDE, re.M)
    assert rights[1:] == ["lifecycleguard ALL=(root) NOPASSWD: /usr/bin/docker exec *"]
    assert FILE.stat().st_mode & 0o777 == 0o755
