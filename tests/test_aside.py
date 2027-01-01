"""Unknown components set aside: never seen, and nothing suggests that they are there."""

import re

import pytest
from django.utils import timezone

from catalog import commands
from catalog.commands import http_command, limited, list_containers_command
from catalog.detection import absent, unknown
from catalog.models import Component, Detector
from catalog.services import Probe
from collect.models import Installation
from collect.rules import outcome, problem
from dashboards.fleet import Fleet, ServerRow
from dashboards.rules import State as Eol
from dashboards.services import server_cves
from inventory.models import Server
from inventory.ssh import Output
from jobs.models import Job
from notify.watch import _settled

from .test_absence import LocalSession, machine  # noqa: F401
from .test_api import add, ask, make_token, packages  # noqa: F401
from .test_collect import component, current, dpkg, run  # noqa: F401

URL = "http://localhost:8080"
WEB = {"type": "http", "target": URL}
MUTE = {"type": "command", "target": "tool -v 2>/dev/null | head -1"}
REFUSED = {http_command(URL): (7, b"")}
NO_CURL = {http_command(URL): (127, b"")}
OK = {http_command(URL): (0, b"HTTP/1.1 200 OK\r\nX: 1.2.3\r\n\r\n\n200")}


def silent(command=MUTE["target"], found=False):
    answer = b"existing\n" if found else b"missing\n"
    return {limited(command): (0, b""), commands.presence_command(command): (0, answer)}


def state():
    [row] = Fleet().servers.values()
    return row


def base():
    """A software that is known, so that the server has a state."""
    component("nginx", "nginx")
    return dpkg(nginx="1.22.1-9")


# What is set apart


@pytest.mark.parametrize(
    ("detector", "replies"), [(WEB, REFUSED), (WEB, NO_CURL), (MUTE, silent())]
)
def test_never_seen_and_without_a_clue(run, detector, replies):  # noqa: F811
    installed = base()
    component("web", detector)
    job = run(installed | replies)
    [item] = job.unknown
    assert item["aside"] and job.undetermined == [] and job.aside == [item]
    row = state()
    assert (row.undetermined, row.aside) == ([], ["web"])
    assert "Not determined" not in run.page and "Set aside, not verified: 1" in run.page
    assert "does not say that they are absent" in run.page
    # Nothing becomes certain: a CVE of this software is not "fixed", and the state is the same.
    server = Server.objects.get()
    assert not _settled(Fleet())(Component.objects.get(name="web").pk, server.pk)
    Installation.objects.all().delete()
    assert state().state == Eol.UNKNOWN  # without anything known, it is never supported


@pytest.mark.parametrize("last", [REFUSED, NO_CURL])
def test_a_software_already_seen_is_never_set_apart(run, last):  # noqa: F811
    installed = base()
    component("web", WEB, "web")
    run(installed | OK)
    job = run(installed | last)
    assert job.aside == [] and len(job.undetermined) == 1 and state().undetermined == ["web"]
    # Even when its installation has ended since, because its detectors could tell it.
    Installation.objects.filter(component__name="web").update(ended_at="2026-01-01T00:00Z")
    assert run(installed | last).aside == []


def test_closed_by_an_admin_then_still_unknown(run, admin_client):  # noqa: F811
    installed = base()
    component("web", WEB)
    run(installed | OK)
    run(installed | REFUSED)
    row = Installation.objects.get(component__name="web")
    admin_client.post(f"/installations/{row.pk}/close/", {"reason": "Uninstalled last month"})
    assert run(installed | REFUSED).undetermined == [] and state().aside == ["web"]
    run(installed | OK)  # it opens again, and counts as seen
    assert ("web", "1.2.3") in current()
    assert run(installed | REFUSED).aside == []


# Clues


ANSWERS = [401, 403, 404, 429, 500, 503, 301, 200, 204, 400]


@pytest.mark.parametrize("code", ANSWERS)
def test_a_service_that_answers_is_a_clue(run, code):  # noqa: F811
    component("web", WEB)
    text = f"HTTP/1.1 {code} X\r\n\r\nhello\n{code}".encode()
    job = run(base() | {http_command(URL): (0, text)})
    assert job.aside == [] and len(job.undetermined) == 1


def test_who_refused_the_connection():
    def cause(url, errors, status=7):
        return commands.read_http(Output(status, "", errors), url, "").cause

    far = "http://web.example.com/"
    refused = "curl: (7) Failed to connect to {} port 80: Connection refused"
    assert cause(far, refused.format("web.example.com")) == "refused"
    assert cause(far, refused.format("proxy.example.com")) == ""
    route = "curl: (7) Failed to connect to refused.example.com port 80: No route to host"
    assert cause("http://refused.example.com/", route) == ""
    assert "--noproxy" in http_command(URL) and "--noproxy" not in http_command(far)
    library = "curl: error while loading shared libraries: libcurl.so.4"
    assert cause(URL, library, 127) == "" and cause(URL, "", 127) == "curl"


@pytest.mark.parametrize("status", [6, 28, 35, 52, 56, 60])
def test_a_failure_of_the_connection_is_a_clue(run, status):  # noqa: F811
    """A name, a certificate or a delay: something else than a closed port."""
    component("web", WEB)
    assert run(base() | {http_command(URL): (status, b"")}).aside == []


def test_a_stopped_container_is_a_clue(run):  # noqa: F811
    component("web", WEB, {"type": "docker", "target": "team/web"})
    line = b"a" * 64 + b"\tteam/web:1.0\t<no value>\tsha256:1\n"
    lists = {
        list_containers_command(False): (0, b""),
        list_containers_command(False, True): (0, b""),
    }
    installed = base() | REFUSED
    assert len(run(installed | lists).aside) == 1
    lists[list_containers_command(False, True)] = (0, line)
    assert run(installed | lists).aside == []


@pytest.mark.parametrize("reply", [(126, b""), (1, b""), (139, b"")])
def test_a_command_that_fails_is_a_clue(run, reply):  # noqa: F811
    """Access refused, a broken program: beside another detector that has none."""
    component("web", WEB, {"type": "command", "target": "web --version"})
    assert run(base() | REFUSED | {limited("web --version"): reply}).aside == []


def test_a_program_or_a_file_that_exists_is_a_clue(run):  # noqa: F811
    component("web", MUTE)
    installed = base()
    assert run(installed | silent(found=True)).aside == []
    # No clear answer to the question is not a "no".
    assert run(installed | {limited(MUTE["target"]): (0, b"")}).aside == []


def test_a_version_that_is_found_beside_is_never_apart(run):  # noqa: F811
    component("web", WEB, "web")
    installed = dpkg(web="1.0-1")
    job = run(installed | REFUSED)
    assert job.aside == [] and current() == [("web", "1.0")]


MUTES = [
    "tool --version 2>/dev/null | head -1",
    "tool --version 2>/dev/null",
    "tool --version 2>/dev/null || true",
    "LANG=C tool --version 2>/dev/null | cut -d' ' -f2 | tr -d v | sort -V | tail -n 1",
    "tool --version 2>/dev/null | grep -oE '[0-9.]+' | head -n1",
    "{0}/app/bin/tool --version 2>/dev/null | head -1",
    "no-such-a -v 2>/dev/null || {0}/app/bin/tool -v 2>/dev/null; true",
    "cat {0}/app/VERSION 2>/dev/null | head -1",
]


@pytest.mark.parametrize("target", MUTES)
def test_a_mute_command(machine, target, monkeypatch):  # noqa: F811
    # The folder of this test plays the part of /opt.
    shared = "|".join(re.escape(str(row)) for row in [machine.folder, *machine.folder.parents])
    monkeypatch.setattr(
        commands, "_SHARED_FOLDER", re.compile(f"{commands._SHARED_FOLDER.pattern}|{shared}")
    )
    target = target.replace("{0}", str(machine.folder))
    result = machine(target)
    assert (result.state, result.cause, result.has_clue) == ("unknown", "mute", False)
    (machine.folder / "app").mkdir()
    machine.add("tool", "#!/no/such/python\n")
    result = machine(target)
    assert result.state == "unknown" and (result.has_clue or not result.cause)


@pytest.mark.parametrize(
    "target",
    [
        "sudo -n no-such-tool -v 2>/dev/null | head -1",  # a refusal would be hidden
        "PATH=/no/such no-such-tool 2>/dev/null | head -1",
        "~/no-such/tool 2>/dev/null | head -1",
        "/opt/no-such-*/bin/tool 2>/dev/null | head -1",  # which one?
        "$TOOL -v 2>/dev/null | head -1",
        "'/opt/no such/tool' -v 2>/dev/null | head -1",
        "no-such-java -jar tool.jar 2>/dev/null | head -1",  # not java, and nobody knows where
        "find / -name no-such 2>/dev/null | head -1",
        # Between quotes, or in another folder: it is not read.
        'cat /no/such 2>/dev/null || echo "$(no-such-tool -v 2>/dev/null)"',
        'v="$(no-such-tool -v 2>/dev/null)"; cat /no/such 2>/dev/null; true',
        'ls /no/such 2>/dev/null | head -1; "$(command -v no-such)" -v 2>/dev/null; true',
        "T=no-such-tool; ls /no/such 2>/dev/null; $T -v 2>/dev/null; true",
        "cat /no/such no-such/version 2>/dev/null | head -1",
        "ls /no/such 2>/dev/null; ./no-such-tool 2>/dev/null; true",
        "for t in $LIST; do $t -v 2>/dev/null; done; true",
        # Accepted forms are few: each one of these hid a broken program, or could.
        "t=$(command -v no-such) || t=/no/such/tool; $t --version 2>/dev/null; true",
        't=$(command -v no-such); if [ -z "$t" ]; then t=/no/such; fi; $t -v 2>/dev/null',
        "for d in $(ls -d /no/such/* 2>/dev/null | head -1); do $d/tool -v 2>/dev/null; done",
        "for d in app app2; do $d/tool -v 2>/dev/null; done; true",
        "no-such -v 2>/dev/null | cut -d= -f2 /no/such/VERSION",
        "no-such -v 2>/dev/null || cut -d= -f2 VERSION; true",
        "no-such -v 2>/dev/null | grep -h 1 VERSION",
        "no-such -v 2>/dev/null | grep -rf VERSION 1",
        "no-such -v 2>/dev/null | grep -f/no/such/VERSION; true",
        "no-such -v 2>/dev/null | grep -rhoe[0-9] || true",
        "no-such -v 2>/dev/null | head -1 VERSION",
        "no-such -v 2>/dev/null | sort VERSION",
        "no-such -v 2>/dev/null | sed -n 'e tool'",
        "no-such -v 2>/dev/null; awk 'BEGIN{system(\"tool -v\")}'",
        "cd && ./app/tool -v 2>/dev/null || no-such -v 2>/dev/null; true",
        "cd /no/such 2>/dev/null; ./app/tool -v 2>/dev/null; true",
        "APP_HOME=/no/such no-such-ctl version 2>/dev/null; true",
        "A=/no/such; no-such -v 2>/dev/null; true",
        "no-such -v 2>/dev/null; app/tool -v 2>/dev/null; true",
        "no-such --class-path=/no/such:/no/such2 --version 2>/dev/null | head -1",
        "no-such -v 2>/dev/null & true",
        "no-such -v 2>/dev/null; { tool -v; } 2>/dev/null",
        "no-such -v 2>/dev/null; eval tool 2>/dev/null; true",
        "no-such -v 2>/dev/null; sh -c 'tool -v' 2>/dev/null; true",
        "env no-such -v 2>/dev/null | head -1",
    ],
)
def test_when_nobody_can_say_what_was_looked_for(target):
    assert commands.presence_command(target) is None

    class Silent:
        def run(self, command, **limits):
            return Output(0)

    # It is then never set aside.
    assert Probe(Silent()).detect(Detector(type="command", target=target)).has_clue


def test_a_mute_condition_that_is_true_is_a_clue(machine):  # noqa: F811
    machine.add("tool", "#!/no/such/python\n")
    result = machine("if command -v tool >/dev/null; then tool -v 2>/dev/null | head -1; fi")
    assert result.cause == "mute" and result.has_clue


@pytest.mark.parametrize(
    "more", ["| awk '/1/'", "; ls | grep no-such", "| cat /no/such", "| grep --file=/no/such"]
)
def test_a_reader_that_is_not_a_filter_is_a_clue(machine, more):  # noqa: F811
    result = machine(f"no-such-tool -v 2>/dev/null {more}; true")
    assert result.state == "unknown" and (result.has_clue or not result.cause)


def test_a_command_that_is_not_answered_is_not_mute():
    class Session(LocalSession):
        def run(self, command, **limits):
            return Output(0, "", "", timed_out=True)

    detector = Detector(type="command", target=MUTE["target"])
    assert Probe(Session("")).detect(detector).cause == ""


# Collections that are not normal


REFUSAL, SILENCE = unknown("Refused.", "refused"), unknown("Nothing.", "mute")
FAILURE = unknown("Status 1.")


def outcomes(failing, others=0, how=SILENCE):
    found = {f"mute{n}": outcome([("command", how)]) for n in range(failing)}
    return found | {f"ok{n}": outcome([("command", absent())]) for n in range(others)}


def test_a_few_mute_commands_are_normal():
    assert not problem(outcomes(9), None, set(), True)  # clearly not found, and not at once
    assert not problem(outcomes(2, how=FAILURE), None, set(), True)
    assert not problem(outcomes(2), None, set(), True)
    assert not problem(outcomes(4, others=20), None, set(), True)
    assert not problem(outcomes(4, 20), {"mute0", "mute1"}, set(), True)


@pytest.mark.parametrize(
    ("found", "former", "known", "is_reliable"),
    [
        (outcomes(0), None, set(), False),  # the packages, or the system, could not be read
        (outcomes(3, others=3, how=FAILURE), None, set(), True),  # half of the commands
        (outcomes(3, others=20), set(), set(), True),  # at once, since the last collection
        (
            {f"web{n}": outcome([("http", REFUSAL)]) for n in range(3)} | outcomes(0, 9),
            set(),
            {"web0", "web1", "web2"},  # known software that is lost at once
            True,
        ),
    ],
)
def test_an_abnormal_collection(found, former, known, is_reliable):
    assert problem(found, former, known, is_reliable)


def mutes(number=3, **fields):
    """Components with a silent command, and the answers of a server that does not have them."""
    replies = {}
    for one in range(number):
        target = f"tool{one} -v 2>/dev/null | head -1"
        component(f"tool{one}", {"type": "command", "target": target}, **fields)
        replies |= silent(target)
    return replies


def test_commands_that_become_silent_at_once(run):  # noqa: F811
    installed, replies = base() | REFUSED, mutes()
    component("web", WEB)
    spoken = {key: (0, b"1.2.3") for key in replies if "head -1" in key and "exists" not in key}
    assert len(spoken) == 3 and run(installed | spoken).is_normal
    Installation.objects.exclude(component__name="nginx").delete()
    for _ in range(2):  # a problem does not become normal because it is still there
        job = run(installed | replies)
        assert job.is_normal is False and job.aside == [] and len(job.undetermined) == 4
        assert "This collection was not normal" in run.page and "Set aside" not in run.page
        assert "Several commands became silent at once." in run.page
    # Their silence is expected when it is their detectors that changed.
    Component.objects.update(detection_changed_at=timezone.now())
    assert len(run(installed | replies).aside) == 4


def test_silent_commands_of_software_that_is_not_there(run):  # noqa: F811
    installed, replies = base() | REFUSED, mutes()
    for _ in range(2):
        job = run(installed | replies)
        assert job.is_normal and len(job.aside) == 3


def test_silent_commands_that_are_hidden(run):  # noqa: F811
    """What another component hides is not a problem that starts again with each collection."""
    fork = component("fork", "fork")
    installed, replies = base(), mutes(ignored_if_present=fork)
    component("web", WEB)
    installed = dpkg(nginx="1.22.1-9", fork="1.0-1") | REFUSED | replies
    for _ in range(3):
        job = run(installed)
        assert job.is_normal and [item["component"] for item in job.aside] == ["web"]


def test_a_clue_is_not_forgotten(run):  # noqa: F811
    """It answered with an error, then it stopped: the failure only became worse."""
    component("web", WEB)
    installed = base()
    broken = {http_command(URL): (0, b"HTTP/1.1 503 X\r\n\r\n\n503")}
    assert run(installed | broken).aside == []
    for _ in range(2):
        assert run(installed | REFUSED).aside == [] and state().undetermined == ["web"]
    # An admin who changes the detector starts again.
    Detector.objects.filter(type="http").update(pattern="Version: (.+)")
    assert len(run(installed | REFUSED).aside) == 1


def test_a_clue_is_not_forgotten_because_of_something_else(run):  # noqa: F811
    fork = component("fork", "fork")
    web = component("web", WEB, ignored_if_present=fork)
    installed = base()
    assert run(installed | {http_command(URL): (0, b"HTTP/1.1 503 X\r\n\r\n\n503")}).aside == []

    def is_forgotten():
        return bool(run(installed | REFUSED).aside)

    detector = fork.detectors.get()  # the one that hides it is changed, then deleted
    detector.target = "fork2"
    detector.save()
    web.refresh_from_db()
    assert web.detection_changed_at and not is_forgotten()
    Component.objects.get(pk=fork.pk).delete()
    assert not is_forgotten()
    for is_active in (False, True):  # not collected for some time
        web.refresh_from_db()
        web.is_active = is_active
        web.save()
        assert not is_forgotten()
    Detector.objects.create(component=web, type="package", target="web")
    assert not is_forgotten()


def test_closed_during_the_collection_that_found_a_clue(run):  # noqa: F811
    installed = base()
    component("web", WEB)
    run(installed | OK)
    job = run(installed | {http_command(URL): (0, b"HTTP/1.1 503 X\r\n\r\n\n503")})
    rows = Installation.objects.filter(component__name="web")
    rows.update(ended_at=job.started_at, closing_reason="Uninstalled")
    assert run(installed | REFUSED).aside == []


def test_a_clue_ends_with_an_absence(run):  # noqa: F811
    target = "if command -v web >/dev/null; then web -v 2>/dev/null; fi"
    component("web", {"type": "command", "target": target})
    condition, installed = commands.condition_command(target), base()
    here = {limited(target): (0, b""), condition: (0, b"existing\n")}
    assert run(installed | here).memory["clues"]
    job = run(installed | here | {condition: (0, b"missing\n")})
    assert job.unknown == [] and job.memory["clues"] == {}


def test_a_clue_before_a_closing_by_an_admin(run, admin_client):  # noqa: F811
    installed = base()
    component("web", WEB)
    run(installed | OK)
    broken = {http_command(URL): (0, b"HTTP/1.1 503 X\r\n\r\n\n503")}
    run(installed | broken)
    row = Installation.objects.get(component__name="web")
    admin_client.post(f"/installations/{row.pk}/close/", {"reason": "Uninstalled last month"})
    assert len(run(installed | REFUSED).aside) == 1
    assert run(installed | broken).aside == []  # a clue after it counts
    assert run(installed | REFUSED).aside == []


def test_a_software_that_was_found_but_hidden_was_seen(run):  # noqa: F811
    fork = component("fork", "fork")
    base()
    component("web", WEB, ignored_if_present=fork)
    run(dpkg(nginx="1.22.1-9", fork="1.0-1") | OK)
    assert ("web", "1.2.3") not in current()
    for _ in range(2):
        job = run(dpkg(nginx="1.22.1-9") | REFUSED)
        assert job.aside == [] and [row["component"] for row in job.undetermined] == ["web"]


def test_a_list_of_packages_that_fails_sets_nothing_apart(run):  # noqa: F811
    component("web", WEB)
    installed = base()
    assert len(run(installed | REFUSED).aside) == 1
    broken = {key: (2, b"") if "dpkg-query" in key else value for key, value in installed.items()}
    job = run(broken | REFUSED)
    assert job.aside == [] and {item["component"] for item in job.undetermined} == {"web", "nginx"}


def test_a_collection_that_fails_changes_nothing(run):  # noqa: F811
    component("web", WEB)
    run(base() | REFUSED)
    Server.objects.update(port=1)
    assert run({}).status == Job.Status.FAILED
    assert state().aside == ["web"] and "Set aside, not verified: 1" in run.page


# Where it is written


def test_a_server_without_curl_says_it(run):  # noqa: F811
    component("web", WEB)
    installed = base()
    run(installed | REFUSED)
    assert "curl is not installed on this server" not in run.page
    run(installed | NO_CURL)
    assert "<strong>curl is not installed on this server</strong>" in run.page


def test_the_number_is_everywhere(run, admin_client, make_token, client):  # noqa: F811
    component("web", WEB)
    run(base() | REFUSED)
    server, web = Server.objects.get(), Component.objects.get(name="web")

    def page(url):
        return admin_client.get(url).content.decode()

    for url in (
        *[f"/dashboards/server/?server={server.pk}", f"/dashboards/history/?server={server.pk}"],
        *["/dashboards/places/", "/dashboards/eol/", "/calendar/", "/cves/", "/software/"],
        *[f"/software/{web.pk}/", "/cves/CVE-2026-0001/", "/jobs/", f"/servers/{server.pk}/"],
    ):
        assert "not verified: 1" in page(url), url
        assert "could not determine" not in page(url), url
    for name in ("places", "software", "calendar", "end-of-life", "cves"):
        answer = admin_client.post(f"/dashboards/export/{name}/", {"format": "csv"})
        assert "not verified: 1" in b"".join(answer).decode("utf-8-sig"), name
    for name in ("server", "history"):
        url = f"/dashboards/export/{name}/?server={server.pk}"
        text = b"".join(admin_client.post(url, {"format": "csv"})).decode("utf-8-sig")
        assert "not verified: web" in text, name
    text = b"".join(admin_client.post("/dashboards/export/servers/", {"format": "csv"}))
    assert "Components set aside" in text.decode("utf-8-sig") and b"web" in text


def test_the_api_keeps_the_complete_list(run, ask):  # noqa: F811
    component("web", WEB)
    job = run(base() | REFUSED)
    server, web = Server.objects.get(), Component.objects.get(name="web")

    [row] = ask("servers/")["results"]
    assert row["undetermined_components"] == ["web"] == row["set_aside_components"]
    answer = ask(f"software/{web.pk}/servers/")
    assert not answer["is_complete"] and answer["undetermined"][0]["is_set_aside"]
    answer = ask("software/?q=web")
    assert not answer["is_complete"]
    assert (answer["undetermined_servers"], answer["set_aside_servers"]) == (1, 1)
    answer = ask(f"collections/{job.pk}/")
    assert answer["undetermined"][0]["aside"] and answer["is_normal"] is True
    assert ask("cves/CVE-2026-0001/")["set_aside_servers"] == 1
    # The pages say "1 not verified" beside the CVEs. An application only gets a "no".
    assert not ask(f"servers/{server.pk}/cves/")["is_complete"]


def test_former_collections_set_nothing_apart(run):  # noqa: F811
    component("web", WEB)
    run(base() | REFUSED)
    Job.objects.update(unknown=[{"component": "web", "reason": "Old."}])
    assert state().undetermined == ["web"] and state().aside == []


def test_beside_the_cves(packages, ask, admin_client):  # noqa: F811
    """On a server where all the rest is complete."""
    Component.objects.update(detection_changed_at=None)
    server = Server.objects.get(name="web-1")
    url = f"servers/{server.pk}/cves/"
    assert ask(url)["is_complete"]
    job = Job.objects.filter(server=server, type="collect", status="done").first()
    name = server.installations.filter(ended_at=None).first().component.name
    job.unknown = [{"component": name, "reason": "x", "aside": True}]
    job.save()
    assert ask(url)["is_complete"] is False
    [entry] = [row for key, row in server_cves(Fleet()).items() if key == server.pk]
    assert entry.is_known and entry.aside == 1  # the pages say the number instead
    cve = ask(url)["results"][0]["cve"]
    page = admin_client.get(f"/cves/{cve}/").content.decode()
    assert "for the software that has this CVE: 1 (servers: 1)" in page
    assert "Set aside, not verified: 1" in admin_client.get("/").content.decode()


def test_the_number_is_the_one_of_the_software():
    row = Fleet()
    row.servers = {n: ServerRow(False, None, aside=["web", "tool"][: 1 + n % 2]) for n in range(4)}
    assert row.aside() == (2, 4) and row.aside(["tool"]) == (1, 2) and row.aside(["x"]) is None
