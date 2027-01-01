"""Discovery of the software that no component watches (CAT-9)."""

import re

import pytest
from django.utils import timezone

from accounts.roles import Role
from audit.models import AuditEntry
from catalog import commands as catalog
from catalog import packages
from catalog.commands import limited, list_containers_command
from catalog.models import Component
from discovery import commands, reading, services
from discovery.models import Sighting, Source, SourceReading, Suggestion
from inventory.models import Server
from jobs.models import Job
from jobs.schedules import TASKS
from jobs.services import enqueue, run_next

from .test_dashboards import install

ID = "a" * 64
SYSTEM = "0::/system.slice"


def unit(name, state="active", path=None):
    path = f"/usr/lib/systemd/system/{name}" if path is None else path
    return f"Id={name}\nActiveState={state}\nFragmentPath={path}\n"


def socket_(address, unit_, protocol="tcp LISTEN"):
    return f"{protocol} 0 511 {address} 0.0.0.0:* uid:1 ino:1 sk:1 cgroup:{unit_} <->\n"


UNITS = "\n".join(
    [
        unit("nginx.service"),
        unit("postgresql@secret-customer.service"),
        unit("mytool.service", path="/etc/systemd/system/mytool.service"),
        unit("oldstyle.service", path="/run/systemd/generator.late/oldstyle.service"),
        unit("stopped.service", "inactive"),
    ]
)
SOCKETS = (
    socket_("0.0.0.0:443", "/system.slice/nginx.service")
    + socket_("[::]:443", "/system.slice/nginx.service")
    + socket_(
        "127.0.0.1:5432",
        "/system.slice/system-postgresql.slice/postgresql@secret-customer.service",
    )
    + socket_("0.0.0.0:8080", "/user.slice/user-1000.slice/session-1.scope")
    + socket_("127.0.0.53%lo:53", "/system.slice/docker-1.scope", "udp UNCONN")
)
DPKG = "".join(
    f"{name}\tii \t{version}\t{source}\t{version}\n"
    for name, version, source in (
        ("nginx-common", "1.22.1-9", "nginx"),
        ("postgresql-common", "248", "postgresql-common"),
        ("oldstyle", "1.0-1", "oldstyle"),
    )
)
OWNERS = (
    "nginx-common: /lib/systemd/system/nginx.service\n"
    "postgresql-common: /lib/systemd/system/postgresql@.service\n"
    "postgresql-common: /lib/systemd/system/postgresql@secret-customer.service\n"
    "oldstyle: /etc/init.d/oldstyle\n"
    "status=0 0\n"
)
CONTAINERS = f"{ID}\tghcr.io/example/app:2.4.1\t<no value>\tsha256:{ID}\n"
PORTS, SERVICES = limited(commands.SOCKETS), limited(commands.SERVICES)
OWNERS_COMMAND = limited(commands.OWNERS["dpkg"])
EVERY, RUNNING = list_containers_command(False, every=True), list_containers_command(False)


@pytest.fixture
def host(remote_server, admin):
    """host.discover(command=(status, text)) replaces some of the usual answers."""

    class Host:
        replies = {
            PORTS: (0, SOCKETS.encode()),
            SERVICES: (0, UNITS.encode()),
            limited(commands.MANAGER): (0, b"dpkg\n"),
            limited(packages.LIST_COMMANDS["dpkg"]): (0, DPKG.encode()),
            OWNERS_COMMAND: (0, OWNERS.encode()),
            EVERY: (0, CONTAINERS.encode()),
        }

        def __init__(self):
            self.live = dict(self.replies)
            self.server = remote_server(self.live)

        def discover(self, changed=None):
            self.live.clear()
            self.live.update(self.replies | {key: value for key, value in (changed or {}).items()})
            assert enqueue(admin, Job.Type.DISCOVER, [self.server]) == 1
            run_next()
            return Job.objects.filter(type="discover").latest("pk")

    return Host()


def names(ignored=False):
    return {
        row.suggestion.name: row
        for row in services.suggestions()
        if bool(row.suggestion.ignored_at) == ignored
    }


def test_what_is_found(host):
    job = host.discover()
    assert (job.status, job.message) == ("done", "")
    found = names()
    assert set(found) == {
        *["nginx-common", "postgresql-common", "mytool", "oldstyle", "ghcr.io/example/app"]
    }
    nginx = found["nginx-common"]
    assert nginx.versions == ["1.22.1-9"] and nginx.services == ["nginx"]
    assert nginx.ports == ["tcp/443"] and found["postgresql-common"].ports == ["tcp/5432"]
    assert found["mytool"].suggestion.kind == "service" and found["mytool"].versions == [""]
    assert found["ghcr.io/example/app"].versions == ["2.4.1"]
    [ports] = SourceReading.objects.filter(source="ports")
    assert ports.others == ["udp/53", "tcp/8080"]
    assert not SourceReading.objects.exclude(reason="").exists()


def test_the_name_of_an_instance_is_never_kept(host):
    host.discover()
    kept = str(list(Suggestion.objects.values()) + list(Sighting.objects.values()))
    kept += str(list(Job.objects.values()) + list(AuditEntry.objects.values()))
    assert "secret-customer" not in kept


def test_the_commands_ask_for_nothing_private():
    every = [commands.MANAGER, commands.SERVICES, commands.SOCKETS, *commands.OWNERS.values()]
    for command in every:
        assert "sudo" not in command and "cat " not in command and "/proc" not in command
        assert "{" not in command.replace("%{=NAME}", "").replace("%{FILENAMES}", "").strip("{ };")
    assert re.findall(r"-p (\w+)", commands.SERVICES) == ["Id", "ActiveState", "FragmentPath"]
    # `p` would give the names of the programs.
    assert commands.SOCKETS == "ss -H -lntue"
    text = list_containers_command(True, every=True)
    assert not re.search(r"Env|Cmd|Args|Entrypoint|Mounts|json", text)


def test_the_commands_are_always_the_same(host):
    """Nothing that a server answered goes into another command."""
    hostile = UNITS.replace("mytool", "a;reboot")
    host.discover({SERVICES: (0, hostile.encode())})
    sent = {command.decode() for command in sent_to(host)}
    assert sent <= set(host.replies) | {RUNNING}


def sent_to(host):
    import gc

    from .ssh_server import SSHServer

    return next(
        item.commands
        for item in gc.get_objects()
        if isinstance(item, SSHServer) and item.port == host.server.port
    )


# What is not known


@pytest.mark.parametrize(
    ("command", "answer", "source", "reason"),
    [
        (SERVICES, (127, b""), "services", "Services: the command failed or is not available."),
        (SERVICES, (0, b""), "services", "no active service at all"),
        (SERVICES, (0, b"ExecStart=x --password=y\n"), "services", "unexpected property"),
        (SERVICES, (0, UNITS.encode() * 4000), "services", "Services: the answer is too long."),
        (SERVICES, (124, b""), "services", "Services: stopped after 15 seconds."),
        (OWNERS_COMMAND, (0, b"nginx: /lib/x\n"), "services", "did not end normally"),
        (OWNERS_COMMAND, (0, b"status=2 0\n"), "services", "did not end normally"),
        (OWNERS_COMMAND, (2, b""), "services", "Packages of the services: the command failed"),
        (PORTS, (127, b""), "ports", "Ports: the command failed or is not available."),
        (PORTS, (0, b"tcp LISTEN 0 1 *:80 *:* ino:1\n"), "ports", "does not name the services"),
        (PORTS, (0, b"garbage\n"), "ports", "unexpected socket"),
        (PORTS, (0, b""), "ports", "no open port at all"),
        (EVERY, (1, b""), "containers", "its containers could not be listed"),
    ],
)
def test_what_cannot_be_read_is_unknown(host, admin_client, command, answer, source, reason):
    host.discover()
    before = set(names())
    job = host.discover({command: answer})
    assert job.status == "done" and "not completely" in job.message
    row = SourceReading.objects.get(source=source)
    assert reason in row.reason and row.read_at < row.checked_at
    assert set(names()) == before  # what was known stays
    page = admin_client.get("/suggestions/").content.decode()
    assert "Some software can be missing from this list" in page
    assert "a component watches everything" not in page


def test_ports_that_cannot_be_read_keep_the_known_ones(host):
    host.discover()
    host.discover({PORTS: (127, b"")})
    assert names()["nginx-common"].ports == ["tcp/443"]


def test_a_port_whose_program_is_not_read(host):
    """Nothing says that a service without a port has none: it is perhaps this one."""
    text = SOCKETS + socket_("0.0.0.0:9000", "unreachable:1a2b")
    host.discover({PORTS: (0, text.encode())})
    found = names()
    assert found["nginx-common"].ports == ["tcp/443"]
    assert not found["nginx-common"].has_unknown_ports and found["mytool"].has_unknown_ports
    row = SourceReading.objects.get(source="ports")
    assert row.reason == "Ports whose program could not be read: 1." and "tcp/9000" in row.others


@pytest.mark.parametrize("group", ["/", "unreachable:1", "/web.slice/nginx.service"])
def test_the_ports_of_a_service_in_another_group(host, group):
    """Never "none seen" when nothing says which program listens."""
    text = SOCKETS.replace("/system.slice/nginx.service", group)
    host.discover({PORTS: (0, text.encode())})
    nginx = names()["nginx-common"]
    assert nginx.has_unknown_ports if group != "/web.slice/nginx.service" else nginx.ports


def test_a_unit_copied_to_be_changed_keeps_its_package(host):
    path = "/etc/systemd/system/nginx.service"
    text = UNITS.replace("/usr/lib/systemd/system/nginx.service", path)
    assert path in text
    host.discover({SERVICES: (0, text.encode())})
    assert "nginx-common" in names() and "nginx" not in names()


# What hides a line, or lets a server be contacted: each condition, one by one


def found_by_a_component(server, **changes):
    """Found with a package of the same source as nginx-common."""
    row = install(server, "Fictional", "1.22", origin="package", source_package="nginx")
    for name, value in changes.items():
        setattr(row, name, value)
    row.save()
    return row


def test_the_same_source_hides_only_what_is_really_watched(host):
    host.discover()
    row = found_by_a_component(host.server)
    assert "nginx-common" not in names()
    row.component.is_active = False
    row.component.save()
    assert "nginx-common" in names()
    row.component.is_active = True
    row.component.save()
    row.origin = "command"
    row.save()
    assert "nginx-common" in names()


def test_an_installation_that_ended_hides_nothing(host):
    host.discover()
    found_by_a_component(host.server, ended_at=timezone.now())
    assert "nginx-common" in names()


def test_an_installation_of_another_server_hides_nothing(host):
    host.discover()
    found_by_a_component(Server.objects.create(name="other", address="192.0.2.9"))
    assert "nginx-common" in names()


@pytest.mark.parametrize("change", [{"is_suspended": True}, {"decommissioned_at": timezone.now()}])
def test_a_server_that_must_not_be_contacted_meanwhile(host, admin, change):
    enqueue(admin, Job.Type.DISCOVER, [host.server])
    Server.objects.filter(pk=host.server.pk).update(**change)
    run_next()
    job = Job.objects.get(type="discover")
    assert job.status == "failed" and not sent_to(host) and not SourceReading.objects.exists()


def test_an_interrupted_discovery_saves_nothing(host, admin, monkeypatch):
    real = services.discover

    def slow(*args):
        Job.objects.filter(type="discover").update(status="interrupted")
        return real(*args)

    monkeypatch.setattr(services, "discover", slow)
    host.discover()
    assert not SourceReading.objects.exists() and not Suggestion.objects.exists()
    assert [server for server, _ in services.gaps().failed] == [host.server]


def test_a_command_that_lasts_too_long(host, monkeypatch):
    class Output:
        text, exit_status, is_truncated, timed_out = "x", 0, False, True

    class Session:
        def run(self, *args, **kwargs):
            return Output()

    with pytest.raises(services.Unknown, match="stopped after"):
        services._ask(Session(), "x", "Ports")


def test_a_system_without_a_known_manager_of_packages(host):
    host.discover({limited(commands.MANAGER): (0, b"none\n")})
    reason = SourceReading.objects.get(source="services").reason
    assert reason.startswith("The packages of this system cannot be read")


def test_images_with_a_strange_name_are_told(host):
    text = CONTAINERS + f"{'b' * 64}\tBad Name:1\t<no value>\tsha256:{ID}\n"
    host.discover({EVERY: (0, text.encode())})
    assert SourceReading.objects.get(source="containers").reason != ""


def test_too_many_names_are_unknown():
    many = range(reading.MOST + 1)
    with pytest.raises(ValueError, match="too many services"):
        reading.services("\n\n".join(unit(f"s{number}.service").strip() for number in many))
    lines = [socket_(f"*:{number + 1}", f"/system.slice/s{number}.service") for number in many]
    with pytest.raises(ValueError, match="too many ports"):
        reading.sockets("".join(lines))


@pytest.mark.parametrize("page", ["/suggestions/ignore/", "/suggestions/servers/"])
def test_a_very_long_number_is_not_an_error(db, admin_client, page):
    data = {"suggestion": "9" * 5000, "server": "9" * 5000}
    assert admin_client.post(page, data).status_code == 302


def test_a_suspended_server_is_not_proposed_for_the_trial(host, admin_client):
    host.discover()
    Server.objects.update(is_suspended=True)
    row = Suggestion.objects.get(name="nginx-common")
    page = admin_client.get(f"/suggestions/{row.pk}/declare/")
    assert page.status_code == 200 and host.server.name not in page.content.decode()


def test_no_port_is_lost(host):
    """systemd listens for a service that is not started yet: no line of the list has this port."""
    text = SOCKETS + socket_("0.0.0.0:6000", "/system.slice/sleeping.socket")
    host.discover({PORTS: (0, text.encode())})
    assert "tcp/6000" in SourceReading.objects.get(source="ports").others


def test_a_package_with_a_strange_name_is_told(host):
    path = b"/usr/lib/systemd/system/nginx.service"
    owners = b"ng;inx: " + path + b"\nstatus=1 0\n"
    host.discover({OWNERS_COMMAND: (0, owners)})
    assert "unexpected characters: 1" in SourceReading.objects.get(source="services").reason
    assert "nginx" not in names()  # not "a service without a package"


def test_an_unknown_version_is_never_hidden():
    assert services._versions({"1.0", ""}) == "1.0, ?" and services._versions({""}) == ""
    assert services._versions({"2.0", "1.0"}) == "1.0, 2.0"
    assert services._versions({f"{number}.0" for number in range(99)}).endswith(", ?")
    long = {f"{number}.{'1' * 28}" for number in range(10, 15)}
    shown = services._versions(long).split(", ")
    assert shown.pop() == "?" and len(shown) == 2 + 1 and set(shown) < long


def test_unknown_ports_are_not_an_absence(host, admin_client):
    host.discover({PORTS: (127, b"")})
    assert names()["nginx-common"].has_unknown_ports
    assert "Not known" in admin_client.get("/suggestions/").content.decode()


def test_only_a_complete_answer_removes_something(host):
    host.discover()
    less = UNITS.split("\n\n", 1)[1]
    refused = less + "\n" + unit("bad name;x.service")
    host.discover({SERVICES: (0, refused.encode())})
    assert "nginx-common" in names()
    assert "unexpected characters: 1" in SourceReading.objects.get(source="services").reason
    host.discover({SERVICES: (0, less.encode())})
    assert "nginx-common" not in names()


def test_without_the_right_to_list_the_stopped_containers(host):
    host.discover({EVERY: (1, b""), RUNNING: (0, CONTAINERS.encode())})
    assert "ghcr.io/example/app" in names()
    assert "docker ps -aq" in SourceReading.objects.get(source="containers").reason


def test_a_failed_connection_is_told(host, admin_client):
    page = admin_client.get("/suggestions/").content.decode()
    assert "Servers that were never read, not known: 1" in page
    Server.objects.filter(pk=host.server.pk).update(port=1)
    host.server.refresh_from_db()
    assert host.discover().status == "failed"
    page = admin_client.get("/suggestions/").content.decode()
    assert "Servers whose last discovery failed: 1" in page
    assert "Nothing was read on any server yet: nothing is known." in page


# Hostile names


HOSTILE = [
    "a;reboot",
    "$(reboot)",
    "`id`",
    "a b",
    "a\tb",
    "-rf",
    "--help",
    "*",
    "nginx*",
    "[a-z]",
    "../../etc/passwd",
    "a'b",
    'a"b',
    "a\\x2db",
    "<script>alert(1)</script>",
    "{{7*7}}",
    "é",
    "x" * 300,
    "\u202egnp",
    "a|b",
    "a&b",
    "a\x00b",
    "",
]


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_name_is_never_kept(host, name):
    text = UNITS + "\n" + unit(f"{name}.service", path="/etc/systemd/system/x.service")
    owners = f"{name}: /lib/systemd/system/nginx.service\nstatus=0 0\n"
    image = f"{ID}\t{name}:1.0\t<no value>\tsha256:{ID}\n"
    host.discover(
        {
            SERVICES: (0, text.encode()),
            OWNERS_COMMAND: (0, owners.encode()),
            EVERY: (0, image.encode()),
        }
    )
    for row in Suggestion.objects.all():
        kinds = {"package": reading.PACKAGE, "service": reading.SERVICE, "image": reading.IMAGE}
        assert kinds[row.kind].fullmatch(row.name)
        assert name == "" or row.name != name
        assert not re.search(r"[^\w.+:/-]", row.name, re.ASCII)


@pytest.mark.parametrize("kind", Suggestion.Kind.values)
@pytest.mark.parametrize("name", HOSTILE)
def test_the_form_checks_the_name_again(admin_client, kind, name):
    """Even if the database had it: neither the name nor a detector is filled in."""
    row = Suggestion(kind=kind, name=name.replace("\x00", "")[:200])
    if row.name.isalnum() and row.name.isascii():
        pytest.skip("an accepted name")
    row.save()
    assert services.declaration(row) == ("", None)
    page = admin_client.get(f"/suggestions/{row.pk}/declare/")
    assert page.status_code == 200
    form = page.context["form"]
    assert not form["name"].value() and not form.detectors.forms[0]["target"].value()


# The page


def test_what_is_watched_is_not_suggested(host):
    host.discover()
    tool = Component.objects.create(name="Web server")
    tool.detectors.create(type="package", target="nginx-c*")
    app = Component.objects.create(name="App")
    app.detectors.create(type="docker", target="example/app")
    assert set(names()) == {"postgresql-common", "mytool", "oldstyle"}
    # An inactive component looks for nothing.
    Component.objects.update(is_active=False)
    assert {"nginx-common", "ghcr.io/example/app"} <= set(names())


def test_the_service_of_another_package_of_the_same_software(host):
    host.discover()
    install(host.server, "nginx", "1.22.1", origin="package", source_package="nginx")
    assert "nginx-common" not in names()


def test_a_component_with_the_same_name_is_told(host, admin_client):
    host.discover()
    component = Component.objects.create(name="MyTool")
    assert names()["mytool"].namesake.name == "MyTool"
    assert (
        "No version of this component is known there"
        in admin_client.get("/suggestions/").content.decode()
    )
    install(host.server, "MyTool", "1.0", origin="command")  # found, whatever the way
    assert "mytool" not in names()
    Component.objects.filter(pk=component.pk).update(is_active=False)
    assert "This component is inactive" in admin_client.get("/suggestions/").content.decode()


def test_the_package_of_a_service_found_by_a_command(host):
    """`docker --version` finds Docker, whose service comes from the package `docker.io`."""
    host.discover()
    row = install(host.server, "nginx", "1.22.1", origin="docker")
    assert "nginx-common" in names()  # a container is not the service of the server
    row.origin = "command"
    row.save()
    assert "nginx-common" not in names()
    # Found on one server, it says nothing of the service of another one, nor of an image.
    other = Server.objects.create(name="other", address="192.0.2.9")
    for sighting in Sighting.objects.filter(suggestion__name="nginx-common"):
        sighting.pk, sighting.server = None, other
        sighting.save()
    assert "nginx-common" in names()
    Sighting.objects.filter(server=other).delete()
    install(host.server, "app", "1.0", origin="command")
    assert "ghcr.io/example/app" in names()
    # Another service of the package can be one that nobody watches.
    Sighting.objects.filter(suggestion__name="nginx-common").update(services=["nginx", "another"])
    assert "nginx-common" in names()


def test_a_package_does_not_hide_the_image_of_the_same_name(host):
    """Nobody reads the version of this container: its CVEs would never be displayed."""
    host.discover()
    row = install(host.server, "app", "1.0", origin="package")
    assert names()["ghcr.io/example/app"].namesake.name == "app"
    row.origin = "docker"
    row.save()
    assert "ghcr.io/example/app" not in names()
    # Nor an image the service of the same name
    install(host.server, "mytool", "1.0", origin="docker")
    assert "mytool" in names()


def test_a_declared_image_is_not_hidden_by_the_package_of_the_server(host):
    host.discover()
    row = install(host.server, "Our app", "9.0", origin="package")
    Suggestion.objects.filter(name="ghcr.io/example/app").update(component=row.component)
    assert "ghcr.io/example/app" in names()
    for origin in ("docker", "http"):
        row.origin = origin
        row.save()
        assert "ghcr.io/example/app" not in names()


def test_the_ports_of_the_former_services_stay_explained(host):
    host.discover()
    host.discover({SERVICES: (127, b"")})
    assert names()["nginx-common"].ports == ["tcp/443"]
    assert SourceReading.objects.get(source="ports").others == ["udp/53", "tcp/8080"]


def test_a_local_diversion_is_not_an_owner():
    text = "local diversion from: /lib/systemd/system/b.service\n"
    text += "local diversion to: /lib/systemd/system/b.service.distrib\nstatus=0 0\n"
    assert reading.dpkg_owners(text) == {}


def test_the_service_of_a_container_is_not_the_one_of_the_server():
    for scope in ("machine.slice/libpod-1.scope/container", "system.slice/docker-1.scope"):
        text = socket_("*:81", f"/{scope}/system.slice/nginx.service")
        assert "nginx" not in reading.sockets(text)[0]


def test_a_declared_service_is_watched_once_it_is_found(host, admin_client):
    host.discover()
    pk = Suggestion.objects.get(name="mytool").pk
    data = {"name": "Our tool", "is_active": "on", "detectors-TOTAL_FORMS": 1}
    data |= {"detectors-INITIAL_FORMS": 0, "detectors-0-type": "command"}
    data |= {"detectors-0-target": "mytool --version", "detectors-0-version_regex": "([0-9.]+)"}
    assert admin_client.post(f"/suggestions/{pk}/declare/", data).status_code == 302
    assert names()["mytool"].namesake.name == "Our tool"
    install(host.server, "Our tool", "1.0", origin="command")
    assert "mytool" not in names()


def test_an_empty_list_says_why(host, admin, admin_client):
    def text(query=""):
        return admin_client.get(f"/suggestions/{query}").content.decode()

    host.discover()
    assert "No suggestion matches" in text("?q=nothing-has-this")
    services.ignore(admin, list(Suggestion.objects.values_list("pk", flat=True)), True)
    assert "the others were ignored" in text() and "watches everything" not in text()


def test_declare_with_a_trial(host, admin_client):
    host.discover()
    row = Suggestion.objects.get(name="nginx-common")
    url = f"/suggestions/{row.pk}/declare/"
    commands_before = len(sent_to(host))
    page = admin_client.get(url).content.decode()
    assert 'value="nginx-common"' in page
    assert f'<option value="{host.server.pk}" selected>' in page
    assert len(sent_to(host)) == commands_before and not Component.objects.exists()

    data = {
        "name": "nginx",
        "is_active": "on",
        "detectors-TOTAL_FORMS": 1,
        "detectors-INITIAL_FORMS": 0,
        "detectors-0-type": "package",
        "detectors-0-target": "nginx-common",
    }
    trial = admin_client.post(url, data | {"action": "try", "server": host.server.pk})
    assert trial.context["trial"] and not Component.objects.exists()
    response = admin_client.post(url, data)
    assert response.status_code == 302 and response["Location"] == "/suggestions/"
    assert "nginx-common" not in names()


def test_ignore_and_undo(host, admin_client):
    host.discover()
    page = admin_client.get("/suggestions/?select=all").content.decode()
    keys = re.findall(r'name="suggestion" value="(\d+)"[^>]* checked', page)
    assert len(keys) == 5
    admin_client.post("/suggestions/ignore/", {"suggestion": keys, "action": "ignore"})
    assert not names() and len(names(ignored=True)) == 5
    host.discover()
    assert not names()  # still ignored after another discovery
    page = admin_client.get("/suggestions/?state=ignored").content.decode()
    assert "nginx-common" in page and "Suggest the selected ones again" in page
    admin_client.post("/suggestions/ignore/", {"suggestion": keys[:1], "action": "undo"})
    assert len(names()) == 1
    actions = AuditEntry.objects.filter(action__startswith="suggestions")
    assert set(actions.values_list("action", "author_name")) == {
        ("suggestions ignored", "alice"),
        ("suggestions no longer ignored", "alice"),
    }


@pytest.mark.parametrize("back", ["https://evil.example.com/", "//evil.example.com", ""])
def test_it_never_sends_to_another_site(admin_client, back):
    response = admin_client.post("/suggestions/ignore/", {"next": back})
    assert response["Location"] == "/suggestions/"


# Who, and when


def test_only_an_admin_sees_it(host, client, make_user):
    host.discover()
    job = Job.objects.get(type="discover")
    Job.objects.filter(pk=job.pk).update(status="failed")
    client.force_login(make_user("bob", Role.MANAGER))
    assert "Discovery" not in client.get("/jobs/").content.decode()
    assert client.post(f"/jobs/{job.pk}/restart/").status_code == 404
    assert not Job.objects.filter(status="queued").exists()
    client.force_login(make_user("carol", Role.ADMIN))
    assert "Discovery" in client.get("/jobs/").content.decode()
    client.post(f"/jobs/{job.pk}/restart/")
    assert Job.objects.filter(status="queued", type="discover").exists()


def test_it_is_never_scheduled():
    assert Job.Type.DISCOVER not in TASKS


def test_a_choice_of_servers(db, admin_client):
    web, old, away = (
        Server.objects.create(name=name, address="192.0.2.1", is_suspended=name == "old")
        for name in ("web", "old", "away")
    )
    Server.objects.filter(pk=away.pk).update(decommissioned_at=timezone.now())
    page = admin_client.get("/suggestions/servers/?select=all").content.decode()
    assert re.findall(r'name="server" value="(\d+)"[^>]* checked', page) == [str(web.pk)]
    admin_client.post("/suggestions/servers/", {"server": [web.pk, old.pk, away.pk, "x"]})
    assert [job.server for job in Job.objects.all()] == [web]
    admin_client.post("/suggestions/servers/", {})
    assert Job.objects.count() == 1


def test_a_decommissioned_server_suggests_nothing(host):
    host.discover()
    Server.objects.update(decommissioned_at=timezone.now())
    assert not names() and not services.gaps()


def test_a_collection_does_not_see_the_jobs_of_a_discovery(host, admin_client):
    host.discover()
    page = admin_client.get(f"/servers/{host.server.pk}/")
    assert page.context["last_job"] is None and page.context["last_success"] is None


# Rules


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ("/system.slice/nginx.service", "nginx"),
        ("/system.slice/ssh.socket", "ssh"),
        ("/system.slice/system-x.slice/x@me.service", "x"),
        ("/system.slice/docker-abc.scope", ""),
        ("/user.slice/user-1.slice/user@1.service/app.slice/x.service", ""),
        ("/", ""),
        ("unreachable:x", ""),
        ("", ""),
    ],
)
def test_the_service_of_a_socket(group, expected):
    assert reading._service_of(group) == expected


@pytest.mark.parametrize("text", ["tcp/0", "tcp/65536", "tcp/x", "sctp/80", "tcp/", "tcp/٣"])
def test_a_wrong_port(text):
    assert not reading.is_port(text)


def test_the_owners_of_red_hat():
    text = "nginx\t/usr/lib/systemd/system/nginx.service\nold\t/etc/rc.d/init.d/old\nstatus=0 0\n"
    owners = reading.rpm_owners(text)
    assert reading.owner_of(reading.Unit("nginx", "/lib/systemd/system/nginx.service"), owners)
    unit_ = reading.Unit("old", "/run/systemd/generator.late/old.service")
    assert reading.owner_of(unit_, owners) == "old"
    for wrong in ("status=1 0\n", "", "nginx\t/x\n", "nginx /x\nstatus=0 0\n"):
        with pytest.raises(ValueError):
            reading.rpm_owners(wrong)


def test_every_source_is_read(host):
    host.discover()
    assert set(SourceReading.objects.values_list("source", flat=True)) == set(Source.values)
    assert catalog.COMMAND_SECONDS == 15
