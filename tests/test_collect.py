import pytest

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.commands import condition_command, limited, list_containers_command
from catalog.models import Component, Detector
from collect import services
from collect.models import Installation
from inventory.models import ConnectionStatus, Server
from jobs.models import Job
from jobs.services import enqueue, run_next

from .test_catalog import system

PHP_COMMAND = "if command -v php >/dev/null; then php --version; fi"
NO_PHP = {limited(PHP_COMMAND): (0, b""), condition_command(PHP_COMMAND): (0, b"missing\n")}
PHP = {"type": "command", "target": PHP_COMMAND}


def dpkg(**versions):
    """Packages of a Debian server; `_` stands for `-` in the names."""
    names = {name.replace("_", "-"): version for name, version in versions.items()}
    lines = [f"{name}\tii \t{version}\t{name}\t{version}\n" for name, version in names.items()]
    return system("debian", "dpkg", "".join(["base\tii \t1.0\tbase\t1.0\n", *lines]).encode())


def component(name, *targets, **fields):
    created = Component.objects.create(name=name, **fields)
    for target in targets:
        values = target if isinstance(target, dict) else {"type": "package", "target": target}
        Detector.objects.create(component=created, **values)
    return created


@pytest.fixture
def run(admin_client, remote_server):
    """Collect the same server again with other replies. Return the job."""
    remote = {}

    def collect(replies):
        if remote:
            remote["replies"].clear()
            remote["replies"].update(replies)
        else:
            remote["replies"] = dict(replies)
            remote["server"] = remote_server(remote["replies"])
        url = f"/servers/{remote['server'].pk}/"
        response = admin_client.post(url + "collect/")
        assert (response.status_code, response["Location"]) == (302, url)
        assert run_next()
        collect.page = admin_client.get(url).content.decode()
        return Job.objects.first()

    return collect


def collect_now(author, server):
    assert enqueue(author, Job.Type.COLLECT, [server]) == 1
    assert run_next()
    return Job.objects.first()


def rows(**filters):
    return [(i.component.name, i.version) for i in Installation.objects.filter(**filters)]


def current():
    return rows(ended_at=None)


def ended():
    return rows(ended_at__isnull=False)


def test_an_update_closes_the_old_version_and_opens_the_new_one(run):
    component("nginx", "nginx")
    assert run(dpkg(nginx="1.22.1-9")).status == Job.Status.DONE
    assert current() == [("nginx", "1.22.1")] and "1.22.1-9" in run.page
    old = Installation.objects.get()
    assert (old.origin, old.name, old.source_package) == ("package", "nginx", "nginx")

    run(dpkg(nginx="1.24.0-1"))
    assert current() == [("nginx", "1.24.0")] and ended() == [("nginx", "1.22.1")]
    assert "History" in run.page

    run(dpkg())
    assert current() == [] and len(ended()) == 2
    run(dpkg(nginx="1.24.0-1"))  # installed again: a new period starts
    assert current() == [("nginx", "1.24.0")] and len(ended()) == 2


def test_same_collection_creates_no_row(run):
    component("nginx", "nginx")
    run(dpkg(nginx="1.22.1-9"))
    before = Installation.objects.get()
    run(dpkg(nginx="1.22.1-9"))
    after = Installation.objects.get()
    assert (after.pk, after.first_seen) == (before.pk, before.first_seen)
    assert after.last_seen > before.last_seen


def test_ssh_failure_closes_nothing(run, monkeypatch):
    component("nginx", "nginx")
    run(dpkg(nginx="1.22.1-9"))
    before = Installation.objects.get().last_seen
    Server.objects.update(port=1)
    job = run(dpkg())
    assert job.status == Job.Status.FAILED and "Unreachable" in job.message
    assert current() == [("nginx", "1.22.1")]
    assert Installation.objects.get().last_seen == before
    assert "Failed" in run.page and "may have changed since" in run.page
    assert Server.objects.get().connection_status == ConnectionStatus.UNREACHABLE


def test_connection_lost_halfway_changes_nothing(run, monkeypatch):
    component("nginx", "nginx")
    component("php", PHP)
    run(dpkg(nginx="1.22.1-9"))
    monkeypatch.setattr(services, "COLLECTION_TIMEOUT", 1)
    job = run(dpkg() | {limited(PHP_COMMAND): None})  # nginx is absent, then nothing answers
    assert job.status == Job.Status.FAILED and "Timed out" in job.message
    assert current() == [("nginx", "1.22.1")]


def test_one_unknown_detector_closes_nothing(run):
    component("php", "php8.2-common", PHP)
    denied = {limited(PHP_COMMAND): (126, b"")}
    job = run({**dpkg(**{"php8.2_common": "8.2.1-1"}), **denied})
    assert current() == [("php", "8.2.1")]
    [item] = job.unknown
    assert item["component"] == "php" and item["key"]
    assert item["reason"] == "The command failed with status 126."

    run({**dpkg(), **denied})
    assert current() == [("php", "8.2.1")]
    assert "Not determined: 1" in run.page and "status 126" in run.page

    run({**dpkg(), **NO_PHP})
    assert current() == [] and "Not determined" not in run.page


def test_unreadable_package_list_closes_nothing(run):
    component("nginx", "nginx")
    run(dpkg(nginx="1.22.1-9"))
    assert len(run(system("debian", "dpkg", b"", status=2)).unknown) == 1
    assert current() == [("nginx", "1.22.1")]


def test_several_versions_on_the_same_server(run):
    component("python", "python3.[0-9]*")
    run(dpkg(**{"python3.11": "3.11.2-6", "python3.12": "3.12.1-1"}))
    assert sorted(current()) == [("python", "3.11.2"), ("python", "3.12.1")]


def test_mysql_is_ignored_when_mariadb_is_present(run):
    mariadb = component("mariadb", "mariadb-server")
    component("mysql", "mysql-server", ignored_if_present=mariadb)
    run(dpkg(mysql_server="8.0.36-1"))
    assert current() == [("mysql", "8.0.36")]
    run(dpkg(mysql_server="8.0.36-1", mariadb_server="10.11.6-1"))
    assert current() == [("mariadb", "10.11.6")] and ended() == [("mysql", "8.0.36")]


def test_inactive_component_is_not_searched_and_keeps_its_history(run):
    nginx = component("nginx", "nginx")
    run(dpkg(nginx="1.22.1-9"))
    Component.objects.filter(pk=nginx.pk).update(is_active=False)
    run(dpkg())
    assert current() == [("nginx", "1.22.1")] and "no longer searched for" in run.page


def test_collected_text_is_escaped(run):
    script = {"type": "command", "target": "tool -v", "pattern": ".+"}
    component("tool", script)
    run({**dpkg(), limited("tool -v"): (0, b"<script>$(id)</script>")})
    assert current() == [("tool", "<script>$(id)</script>")]
    assert "&lt;script&gt;$(id)" in run.page and "<script>" not in run.page


def test_system_and_last_contact_are_saved(run):
    run(dpkg())
    server = Server.objects.get()
    assert server.os.startswith("Debian GNU/Linux 12") and server.last_contact
    assert server.connection_status == ConnectionStatus.OK


def test_first_contact_with_a_password_waits_for_an_admin(run):
    run(dpkg())
    Server.objects.update(host_key="", last_contact=None)
    job = run(dpkg())
    assert job.status == Job.Status.FAILED and "Host key to approve" in job.message
    assert Server.objects.get().pending_host_key


def test_server_modified_during_the_collection(admin, remote_server, monkeypatch):
    component("nginx", "nginx")
    server = remote_server(dpkg(nginx="1.22.1-9"))
    connect = services.ssh.connect

    def slow(*args):
        Server.objects.update(address="192.0.2.9")
        return connect(*args)

    monkeypatch.setattr(services.ssh, "connect", slow)
    job = collect_now(admin, server)
    assert job.status == Job.Status.FAILED and "modified" in job.message
    assert not Installation.objects.exists()


def test_component_deleted_during_the_collection(admin, remote_server, monkeypatch):
    component("nginx", "nginx")
    component("curl", "curl")
    connect = services.ssh.connect

    def slow(*args):
        Component.objects.get(name="curl").delete()
        return connect(*args)

    monkeypatch.setattr(services.ssh, "connect", slow)
    server = remote_server(dpkg(nginx="1.22.1-9", curl="7.88.1-1"))
    assert collect_now(admin, server).status == Job.Status.DONE
    assert current() == [("nginx", "1.22.1")]


def test_unexpected_error_ends_the_job(run, monkeypatch, caplog):
    def broken(*args):
        raise RuntimeError("private detail")

    monkeypatch.setattr(services, "_save", broken)
    job = run(dpkg())
    assert job.status == Job.Status.FAILED and "private" not in job.message
    assert "private detail" in caplog.text


def test_suspended_server_is_not_contacted(admin_client, db):
    server = Server.objects.create(name="web-1", address="192.0.2.1", is_suspended=True)
    response = admin_client.post(f"/servers/{server.pk}/collect/", follow=True)
    assert "is suspended" in response.content.decode() and not Job.objects.exists()


def test_viewer_reads_the_versions_without_the_button(client, make_user, run):
    component("nginx", "nginx")
    run(dpkg(nginx="1.22.1-9"))
    client.force_login(make_user("bob", Role.VIEWER))
    content = client.get(f"/servers/{Server.objects.get().pk}/").content.decode()
    assert "1.22.1-9" in content and "Collect now" not in content


def test_a_component_is_ignored_through_the_form(admin_client):
    def save(pk, name, target, **other):
        detectors = {
            "detectors-INITIAL_FORMS": 0,
            "detectors-TOTAL_FORMS": 1,
            "detectors-0-type": "package",
            "detectors-0-target": target,
        }
        url = f"/components/{pk}/" if pk else "/components/new/"
        data = {"name": name, "is_active": "on", **detectors, **other}
        return admin_client.post(url, data).status_code

    assert save(None, "mariadb", "mariadb-server") == 302
    mariadb = Component.objects.get()
    assert save(None, "mysql", "mysql-server", ignored_if_present=mariadb.pk) == 302
    mysql = Component.objects.get(name="mysql")
    assert mysql.ignored_if_present == mariadb
    assert AuditEntry.objects.first().details["ignored if present"] == "mariadb"
    # Itself, a component that is hidden, and one that already hides another.
    assert save(mysql.pk, "mysql", "x", ignored_if_present=mysql.pk) == 200
    assert save(None, "percona", "x", ignored_if_present=mysql.pk) == 200
    other = component("other", "other")
    assert save(mariadb.pk, "mariadb", "x", ignored_if_present=other.pk) == 200


def test_a_doubt_about_another_component_hides_nothing(run):
    """The one that hides it is unknown everywhere, such as with an HTTP detector."""
    fork = component("fork", PHP)
    component("tool", "tool", ignored_if_present=fork)
    broken = {limited(PHP_COMMAND): (3, b"")}
    job = run(dpkg(tool="1.0-1") | broken)
    assert current() == [("tool", "1.0")]
    assert {item["component"] for item in job.unknown} == {"fork", "tool"}
    assert Installation.objects.get().start_is_unsure
    run(dpkg(tool="2.0-1") | broken)
    assert current() == [("tool", "2.0")] and ended() == [("tool", "1.0")]
    run(dpkg() | broken)  # its own detector answered
    assert current() == []
    run(dpkg(tool="2.0-1") | {limited(PHP_COMMAND): (0, b"8.2.1")})
    assert current() == [("fork", "8.2.1")]


def test_a_software_that_is_found_is_never_hidden_by_a_failure(run):
    """The one that hides it was known, and can stay unknown for ever: it was perhaps replaced."""
    fork = component("fork", PHP)
    component("tool", "tool", ignored_if_present=fork)
    packages, broken = dpkg(tool="1.0-1"), {limited(PHP_COMMAND): (3, b"")}
    run(packages | {limited(PHP_COMMAND): (0, b"8.2.1")})
    assert current() == [("fork", "8.2.1")]
    job = run(packages | broken)
    assert sorted(current()) == [("fork", "8.2.1"), ("tool", "1.0")]
    assert {item["component"] for item in job.unknown} == {"fork", "tool"}
    assert Installation.objects.get(component__name="tool").start_is_unsure
    run(packages | {limited(PHP_COMMAND): (0, b"8.2.1")})
    assert current() == [("fork", "8.2.1")]


def test_the_start_of_a_doubtful_software_is_unsure(run):
    """Both were absent for certain: only the doubt can say it."""
    fork = component("fork", PHP)
    component("tool", "tool", ignored_if_present=fork)
    run(dpkg() | NO_PHP)
    run(dpkg(tool="1.0-1") | {limited(PHP_COMMAND): (3, b"")})
    assert current() == [("tool", "1.0")] and Installation.objects.get().start_is_unsure


def test_a_container_that_is_stopped_keeps_its_versions(run):
    component("tool", {"type": "docker", "target": "team/tool"})

    def containers(running, *others):
        lists = {False: running, True: [*running, *others]}
        return dpkg() | {
            list_containers_command(False, every): (
                0,
                "".join(
                    f"{tag[0] * 64}\tteam/tool:{tag}\t<no value>\t{tag}\n" for tag in tags
                ).encode(),
            )
            for every, tags in lists.items()
        }

    run(containers(["1.0"]))
    assert current() == [("tool", "1.0")]
    job = run(containers([], "1.0"))
    assert current() == [("tool", "1.0")] and "stopped" in job.unknown[0]["reason"]
    run(containers(["2.0"], "1.0"))  # the former one was not deleted
    assert sorted(current()) == [("tool", "1.0"), ("tool", "2.0")]
    job = run(containers(["2.0"]))
    assert current() == [("tool", "2.0")] and job.unknown == []
    run(containers([]))
    assert current() == []
