import time
from pathlib import Path

import pytest

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.commands import http_command, limited, list_containers_command
from catalog.detection import State, combine
from catalog.models import Component, Detector
from catalog.packages import LIST_COMMANDS, OS_RELEASE_COMMAND
from inventory import ssh
from inventory.models import Server
from inventory.services import ssh_target

DATA = Path(__file__).parent / "data"
OPENSSH = b"openssh-server\tii \t1:9.2p1-2+deb12u3\topenssh\t1:9.2p1-2+deb12u3\n"


def form_data(*targets, name="OpenSSH", active=True, saved=(), **extra):
    data = {"name": name, "detectors-INITIAL_FORMS": len(saved)}
    data["detectors-TOTAL_FORMS"] = len(targets)
    if active:
        data["is_active"] = "on"
    for i, target in enumerate(targets):
        fields = target if isinstance(target, dict) else {"type": "package", "target": target}
        data |= {f"detectors-{i}-{key}": value for key, value in fields.items()}
    for i, detector in enumerate(saved):
        data[f"detectors-{i}-id"] = detector.pk
    return {**data, **extra}


def system(name, manager, packages=None, status=0):
    if packages is None:
        packages = (DATA / f"{name}-packages.txt").read_bytes()
    os_release = (DATA / f"{name}-os-release.txt").read_bytes()
    return {OS_RELEASE_COMMAND: (0, os_release), LIST_COMMANDS[manager]: (status, packages)}


def attempt(client, server, *targets, **options):
    data = form_data(*targets, action="try", server=server.pk, **options)
    response = client.post("/components/new/", data)
    assert response.status_code == 200
    return response


# Components


def test_component_life(admin_client):
    data = form_data("apache2", "httpd", "", name="Apache")
    assert admin_client.post("/components/new/", data)["Location"] == "/components/"
    component = Component.objects.get()
    detectors = list(component.detectors.all())
    assert [d.target for d in detectors] == ["apache2", "httpd"]
    entry = AuditEntry.objects.first()
    assert entry.action == "component created"
    assert entry.details["detectors"] == "package: apache2, package: httpd"

    url = f"/components/{component.pk}/"
    data = form_data("apache2", "httpd", name="Apache", saved=detectors)
    admin_client.post(url, {**data, "detectors-0-DELETE": "on"})
    changes = {"detectors": ["package: apache2, package: httpd", "package: httpd"]}
    assert AuditEntry.objects.first().details == changes

    admin_client.post(url + "delete/")
    assert not Component.objects.exists() and not Detector.objects.exists()


@pytest.mark.parametrize(
    "data",
    [
        form_data("", ""),
        form_data("bash", name=""),
        form_data("bash", name="EXISTING"),
        form_data("bash", "bash"),
        form_data("bash; id"),
        form_data("$(id)"),
        form_data("-W"),
        form_data({"type": "package", "target": "bash", "pattern": "x"}),
        form_data({"type": "command", "target": "php --version", "pattern": "("}),
        form_data({"type": "command", "target": "php --version", "container_command": "x"}),
        form_data({"type": "docker", "target": "n8n:1.2"}),
        form_data({"type": "docker", "target": "n8n;id"}),
        form_data({"type": "docker", "target": "n8n", "container_command": "n8n 'x"}),
        form_data({"type": "http", "target": "http://localhost"}),
        form_data({"type": "http", "target": "file:///etc/passwd", "pattern": "x"}),
        form_data({"type": "http", "target": "http://user:x@localhost", "pattern": "x"}),
    ],
)
def test_invalid_component_is_refused(admin_client, data):
    Component.objects.create(name="Existing")
    assert admin_client.post("/components/new/", data).status_code == 200
    assert Component.objects.count() == 1


def test_manager_does_not_see_the_catalog(client, make_user):
    client.force_login(make_user("mia", Role.MANAGER))
    assert client.get("/components/").status_code == 403


# Trial


def test_combine():
    present, absent, unknown = State.PRESENT, State.ABSENT, State.UNKNOWN
    assert combine([absent, unknown, present]) == present
    assert combine([absent, unknown]) == unknown
    assert combine([absent, absent]) == absent
    assert combine([]) == unknown


def test_trial_on_debian_saves_nothing(admin_client, remote_server):
    server = remote_server(system("debian", "dpkg", OPENSSH))
    count = AuditEntry.objects.count()
    response = attempt(admin_client, server, "openssh-server", "httpd", name="")
    trial = response.context["trial"]
    assert trial.state == State.PRESENT
    assert [result.state for _, result in trial.results] == [State.PRESENT, State.ABSENT]
    content = response.content.decode()
    for value in (
        "<strong>9.2p1</strong>",
        "1:9.2p1-2+deb12u3",
        'data-label="Source package">openssh</td>',
        "bookworm",
    ):
        assert value in content
    assert not response.context["form"].errors

    assert not Component.objects.exists()
    [entry] = AuditEntry.objects.all()[: AuditEntry.objects.count() - count]
    assert (entry.action, entry.object_name) == ("detectors tried", "web-1")
    assert entry.details == {"detectors": "package: openssh-server, package: httpd"}
    server.refresh_from_db()
    assert server.tested_at is None and server.last_contact is None


@pytest.mark.parametrize("name", ["rocky", "alma"])
def test_trial_on_the_red_hat_family(admin_client, remote_server, name):
    server = remote_server(system(name, "rpm"))
    trial = attempt(admin_client, server, "openssl-libs").context["trial"]
    [(_, result)] = trial.results
    assert [found.source for found in result.found] == ["openssl"]


def test_trial_uses_unsaved_changes(admin_client, remote_server):
    server = remote_server(system("debian", "dpkg", OPENSSH))
    component = Component.objects.create(name="OpenSSH")
    saved = [component.detectors.create(target="old"), component.detectors.create(target="other")]
    data = form_data("openssh-server", "other", saved=saved, action="try", server=server.pk)
    response = admin_client.post(
        f"/components/{component.pk}/", {**data, "detectors-1-DELETE": "on"}
    )
    results = response.context["trial"].results
    assert [(d.target, r.state) for d, r in results] == [("openssh-server", State.PRESENT)]
    assert component.detectors.first().target == "old"


@pytest.mark.parametrize(
    "replies",
    [
        {},  # nothing works
        system("debian", "dpkg", b"", status=127),  # dpkg unavailable
        system("debian", "dpkg", b""),
        system("debian", "dpkg", OPENSSH, status=2),
        system("debian", "dpkg", b"unexpected\n"),
        {OS_RELEASE_COMMAND: (0, b"ID=alpine\n"), LIST_COMMANDS["dpkg"]: (0, OPENSSH)},
    ],
)
def test_a_failure_is_unknown_never_absent(admin_client, remote_server, replies):
    trial = attempt(admin_client, remote_server(replies), "httpd").context["trial"]
    assert trial.state == State.UNKNOWN
    assert all(result.state == State.UNKNOWN and result.reason for _, result in trial.results)


def test_oversized_output_is_unknown(admin_client, remote_server, monkeypatch):
    monkeypatch.setattr(ssh, "MAX_OUTPUT", 1000)
    server = remote_server(system("debian", "dpkg", OPENSSH * 1000))
    trial = attempt(admin_client, server, "httpd").context["trial"]
    assert trial.state == State.UNKNOWN


def test_failed_connection_is_unknown_and_sends_no_password(admin_client, remote_server):
    server = remote_server({})
    Server.objects.update(host_key="")
    response = attempt(admin_client, server, "httpd")
    assert response.context["trial"].state == State.UNKNOWN
    assert b"Host key to approve" in response.content
    server.refresh_from_db()
    assert server.pending_host_key == ""


def test_values_from_the_server_are_escaped(admin_client, remote_server):
    packages = b"bash\tii \t<script>x</script>\tbash\t1\n"
    server = remote_server(system("debian", "dpkg", packages))
    response = attempt(admin_client, server, "bash")
    assert b"&lt;script&gt;" in response.content and b"<script>" not in response.content


def test_suspended_server_cannot_be_chosen(admin_client, remote_server):
    server = remote_server({})
    Server.objects.update(is_suspended=True)
    assert attempt(admin_client, server, "bash").context["trial"] is None


def test_adding_a_detector_keeps_what_was_typed_without_errors(admin_client):
    data = form_data("apache2", "", name="", action="add")
    response = admin_client.post("/components/new/", data)
    content = response.content.decode()
    assert "Detector 3" in content and "Detector 4" not in content
    assert 'value="apache2"' in content and "errorlist" not in content
    assert not Component.objects.exists()


@pytest.mark.parametrize("total", ["", "x", "-1", "20", "999999999"])
def test_adding_a_detector_with_an_unexpected_count(admin_client, total):
    data = {**form_data("a", action="add"), "detectors-TOTAL_FORMS": total}
    response = admin_client.post("/components/new/", data)
    assert response.status_code == 200
    assert "Detector 21" not in response.content.decode()


def test_trial_with_every_type(admin_client, remote_server):
    container = b"a" * 64 + b"\tn8nio/n8n:1.70.2\t<no value>\tsha256:1\n"
    php = b'PHP 8.2.29 (cli) $(touch /tmp/x) "quoted" <b>bold</b>\n'
    jenkins = b"HTTP/1.1 403\r\nX-Jenkins: 2.492.1\r\n\r\n\n403"
    replies = system("debian", "dpkg", OPENSSH) | {
        limited("php --version"): (0, php),
        list_containers_command(False): (0, container),
        list_containers_command(False, every=True): (0, container),
        http_command("http://localhost:8080"): (0, jenkins),
    }
    detectors = [
        "openssh-server",
        {"type": "command", "target": "php --version", "pattern": "PHP .*"},
        {"type": "docker", "target": "n8n"},
        {"type": "http", "target": "http://localhost:8080", "pattern": r"^X-Jenkins: (.+)$"},
    ]
    response = attempt(admin_client, remote_server(replies), *detectors)
    versions = [result.found[0].version for _, result in response.context["trial"].results]
    assert versions[0::2] == ["9.2p1", "1.70.2"] and versions[3] == "2.492.1"
    # Text from the server stays text.
    assert versions[1] == php.decode().strip()
    escaped = "$(touch /tmp/x) &quot;quoted&quot; &lt;b&gt;bold&lt;/b&gt;"
    assert escaped in response.content.decode()


def test_a_failing_detector_does_not_stop_the_others(admin_client, remote_server):
    replies = system("debian", "dpkg", OPENSSH) | {limited("php --version"): (139, b"")}
    php = {"type": "command", "target": "php --version"}
    trial = attempt(admin_client, remote_server(replies), php, "openssh-server").context["trial"]
    assert [r.state for _, r in trial.results] == [State.UNKNOWN, State.PRESENT]
    assert trial.state == State.PRESENT


def test_command_that_never_answers_is_abandoned(remote_server):
    server = remote_server({"slow": None})
    with ssh.connect(ssh_target(server)) as session:
        start = time.monotonic()
        assert session.run("slow", seconds=0.3).timed_out
        assert time.monotonic() - start < 2
        assert session.run("other").exit_status == 127  # the session still works
