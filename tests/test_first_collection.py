"""The forms of a server: "Save and collect", then the page that follows the collection."""

import threading

import pytest
from django.db import connection
from django.test import Client
from django.test.utils import CaptureQueriesContext

from accounts.roles import Role
from audit.models import AuditEntry
from inventory import services
from inventory.models import ConnectionStatus, Server, SSHProfile, Tag
from jobs.models import Heartbeat, Job
from jobs.services import claim, run_next

from .test_ssh import PASSWORD, RSA, key_profile, profile, ssh_server  # noqa: F401

NEW = "/servers/new/"


@pytest.fixture
def manager(client, make_user):
    client.force_login(make_user("mia", Role.ADMIN))
    return client


@pytest.fixture
def data(profile):  # noqa: F811
    return {
        "name": "web-1",
        "address": "192.0.2.1",
        "port": "22",
        "notes": "",
        "profile": profile.pk,
        "action": "collect",
    }


def actions():
    entries = AuditEntry.objects.exclude(action="logged in")
    return sorted(entries.values_list("action", flat=True))


def jobs():
    return Job.objects.filter(type=Job.Type.COLLECT)


def text(response):
    return response.content.decode()


# New server


def test_save_and_collect(manager, data):
    response = manager.post(NEW, data)
    server = Server.objects.get()
    assert response["Location"] == f"/servers/{server.pk}/"
    assert jobs().get().server == server
    assert actions() == ["collection requested", "server created"]
    page = text(manager.get(response["Location"]))
    assert "Queued" in page and "Collect now" not in page


def test_save_alone_contacts_nothing(manager, data):
    assert manager.post(NEW, {**data, "action": "save"})["Location"] == "/servers/manage/"
    assert Server.objects.exists() and not Job.objects.exists()


@pytest.mark.parametrize(
    ("change", "field"), [({"profile": ""}, "profile"), ({"is_suspended": "on"}, "is_suspended")]
)
def test_what_cannot_be_collected_is_not_saved(manager, data, change, field):
    response = manager.post(NEW, {**data, **change})
    assert list(response.context["form"].errors) == [field]
    assert not Server.objects.exists() and not Job.objects.exists()
    assert manager.post(NEW, {**data, **change, "action": "save"}).status_code == 302


def test_nothing_is_saved_when_the_request_fails(manager, data, monkeypatch):
    def fail(*args):
        raise RuntimeError

    monkeypatch.setattr("collect.saving.enqueue", fail)
    with pytest.raises(RuntimeError):
        manager.post(NEW, data)
    assert not Server.objects.exists() and not actions()


def test_viewer_cannot_use_it(client, make_user, data):
    client.force_login(make_user("eve", Role.VIEWER))
    server = Server.objects.create(name="db-1", address="192.0.2.2")
    for url in (NEW, f"/servers/{server.pk}/edit/"):
        assert client.post(url, data).status_code == 403
    assert Server.objects.count() == 1 and not Job.objects.exists()
    assert "Save and collect" not in text(client.get(f"/servers/{server.pk}/"))


# Form sent twice


@pytest.mark.parametrize("action", ["collect", "save"])
def test_form_sent_twice(manager, data, action):
    data["action"] = action
    manager.post(NEW, data)
    jobs().update(status=Job.Status.DONE)  # even when the first collection is over
    before = actions()
    response = manager.post(NEW, {**data, "name": "WEB-1"}, follow=True)
    server = Server.objects.get()
    assert response.redirect_chain == [(f"/servers/{server.pk}/", 302)]
    assert "already exists" in text(response) and "nothing was saved" in text(response)
    assert "no collection was requested" in text(response)
    assert jobs().count() == (action == "collect") and actions() == before


@pytest.mark.parametrize("change", [{"address": "192.0.2.2"}, {"port": "2222"}, {"profile": ""}])
def test_same_name_for_another_server_is_an_error(manager, data, change):
    manager.post(NEW, data)
    response = manager.post(NEW, {**data, "action": "save", **change})
    assert "A server with that name already exists" in text(response)
    assert Server.objects.count() == 1 and jobs().count() == 1


@pytest.mark.django_db(transaction=True)
def test_form_sent_twice_at_the_same_time(make_user, data):
    """Both requests find the name free: the table refuses the second one."""
    user, results = make_user("mia", Role.ADMIN), []
    clients = [Client() for _ in range(2)]
    for client in clients:
        client.force_login(user)
    barrier = threading.Barrier(2, timeout=10)
    lock = services._lock_tags

    def together():
        barrier.wait()
        lock()

    def send(client):
        try:
            results.append(client.post(NEW, data)["Location"])
        finally:
            connection.close()

    services._lock_tags = together
    try:
        threads = [threading.Thread(target=send, args=[client]) for client in clients]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        services._lock_tags = lock
    assert results == [f"/servers/{Server.objects.get().pk}/"] * 2
    assert jobs().count() == 1
    assert actions() == ["collection requested", "server created"]


# Edited server


@pytest.fixture
def server(data, manager):
    manager.post(NEW, data)
    return Server.objects.get()


def edit(client, server, data, **changes):
    return client.post(f"/servers/{server.pk}/edit/", {**data, **changes}, follow=True)


def test_edit_and_collect(manager, server, data):
    jobs().delete()
    response = edit(manager, server, data, address="192.0.2.9")
    assert response.redirect_chain == [(f"/servers/{server.pk}/", 302)]
    assert "collection requested" in text(response) and jobs().count() == 1
    server.refresh_from_db()
    assert server.address == "192.0.2.9"


def test_queued_collection_uses_the_new_values(manager, server, data):
    response = edit(manager, server, data, address="192.0.2.9")
    assert jobs().count() == 1
    assert "already queued: it will use the new values" in text(response)


@pytest.mark.parametrize("change", [{"address": "192.0.2.9"}, {"port": "2222"}, {"profile": "new"}])
def test_running_collection_is_not_doubled(manager, server, data, change):
    if "profile" in change:
        other = SSHProfile.objects.create(name="Other", username="guard", auth_type="password")
        change = {"profile": other.pk}
    claim()
    page = text(edit(manager, server, data, **change))
    assert jobs().count() == 1
    assert "its result will be dropped" in page and "Collect again when it ends" in page


def test_running_collection_is_still_valid_after_other_changes(manager, server, data):
    claim()
    page = text(edit(manager, server, data, notes="Rack 2"))
    assert jobs().count() == 1
    assert "already running" in page and "will be dropped. Collect" not in page


def test_change_saved_before_the_request_is_not_forgotten(manager, server, data):
    """The form does not know with which values the collection started."""
    claim()
    edit(manager, server, data, action="save", address="192.0.2.9")
    page = text(edit(manager, server, data, address="192.0.2.9"))
    assert jobs().count() == 1
    assert "no other one is requested" in page and "changed since it started" in page


def test_worker_cannot_start_the_collection_meanwhile(manager, server, data):
    with CaptureQueriesContext(connection) as queries:
        edit(manager, server, data, address="192.0.2.9")
    locks = [query["sql"] for query in queries if "FOR UPDATE" in query["sql"]]
    assert any('FROM "jobs_job"' in sql for sql in locks)


def test_title_keeps_the_name_of_the_server(manager, server, data):
    Server.objects.create(name="db-1", address="192.0.2.2")
    page = text(edit(manager, server, data, name="db-1"))
    assert "already exists" in page
    assert "Edit web-1" in page and "Edit db-1" not in page


def test_edit_does_not_choose_a_profile(manager, profile):  # noqa: F811
    server = Server.objects.create(name="db-1", address="192.0.2.2")
    form = manager.get(f"/servers/{server.pk}/edit/").context["form"]
    assert form["profile"].value() is None


def test_running_collection_ends_without_the_former_server(manager, server, data, monkeypatch):
    """What the message promises: nothing of the former machine is saved."""

    def connect(target, timeout):
        assert target.address == "192.0.2.1"
        edit(manager, server, data, address="192.0.2.9")
        from inventory import ssh

        raise ssh.ConnectionFailed(ConnectionStatus.UNREACHABLE)

    monkeypatch.setattr("inventory.ssh.connect", connect)
    run_next()
    job = jobs().get()
    assert job.status == Job.Status.FAILED and "modified during the collection" in job.message
    server.refresh_from_db()
    assert server.connection_status == "" and server.last_contact is None


# Host keys


def test_no_password_before_the_approval(manager, data, ssh_server):  # noqa: F811
    remote = ssh_server()
    manager.post(NEW, {**data, "address": "127.0.0.1", "port": remote.port})
    run_next()
    server = Server.objects.get()
    assert remote.attempts == [] and server.host_key == "" and server.pending_host_key
    page = text(manager.get(f"/servers/{server.pk}/"))
    assert jobs().get().status == Job.Status.FAILED and "Host key to approve" in page
    assert 'href="#pending"' in page
    assert PASSWORD not in page


def test_approval_starts_nothing(admin_client, data, ssh_server):  # noqa: F811
    remote = ssh_server()
    admin_client.post(NEW, {**data, "address": "127.0.0.1", "port": remote.port})
    run_next()
    server = Server.objects.get()
    approval = {"fingerprint": server.pending_fingerprint}
    page = text(admin_client.post(f"/servers/{server.pk}/approve/", approval, follow=True))
    assert jobs().count() == 1 and remote.attempts == [] and "Collect now" in page


def test_result_of_the_test_is_kept(manager, data, ssh_server, key_profile):  # noqa: F811
    remote = ssh_server(public_key=RSA)
    data |= {"address": "127.0.0.1", "port": remote.port, "profile": key_profile.pk}
    manager.post(NEW, {**data, "action": "test"})
    assert not Server.objects.exists() and not Job.objects.exists()
    manager.post(NEW, data)
    server = Server.objects.get()
    assert server.connection_status == ConnectionStatus.OK and server.host_key_is_automatic


# Form


def test_first_button_saves_and_collects(manager, server):
    """The Enter key presses the first button of a form."""
    for url in (NEW, f"/servers/{server.pk}/edit/"):
        form = text(manager.get(url)).split('id="edit-form"')[1]
        first, second = form.split("<button")[1:3]
        assert 'value="collect"' in first and "Save and collect" in first
        assert 'value="save"' in second


def test_single_profile_is_already_chosen(manager, profile):  # noqa: F811
    assert manager.get(NEW).context["form"]["profile"].value() == profile.pk
    SSHProfile.objects.create(name="Other", username="guard", auth_type="password")
    assert not manager.get(NEW).context["form"]["profile"].value()


def test_optional_fields_are_folded(manager, data):
    tag = Tag.objects.create(name="Web")
    assert "<details>" in text(manager.get(NEW))
    invalid = {**data, "name": ""}
    assert "<details>" in text(manager.post(NEW, invalid))
    for change in ({"notes": "Rack 2"}, {"tags": [tag.pk]}, {"is_suspended": "on"}):
        assert "<details open>" in text(manager.post(NEW, {**invalid, **change}))
    assert "<details open>" in text(manager.post(NEW, {**data, "tags": ["999"]}))


# Page of the server


def test_nothing_is_known_before_the_first_success(manager, server):
    url = f"/servers/{server.pk}/"
    for status in Job.Status.QUEUED, Job.Status.RUNNING, Job.Status.FAILED:
        jobs().update(status=status, message="Unreachable." if status == "failed" else "")
        page = text(manager.get(url))
        assert "<strong>Unknown</strong>: no collection has succeeded yet" in page
        assert "No component" not in page and "0 CVE" not in page
        assert jobs().get().get_status_display() in page
    assert "Unreachable." in page


def test_stopped_worker_is_said(manager, server):
    assert "The worker" in text(manager.get(f"/servers/{server.pk}/"))
    Heartbeat.objects.all().delete()
    assert 'http-equiv="refresh"' not in text(manager.get(f"/servers/{server.pk}/"))
