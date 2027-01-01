import io
import socket
import time

import paramiko
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from accounts.roles import Role
from audit.models import AuditEntry
from collect import services as collect
from config.crypto import encrypt, parse_keys
from discovery import services as discovery
from inventory import services, ssh
from inventory.models import ConnectionStatus as Status
from inventory.models import Server, SSHProfile
from inventory.rules import fingerprint, host_key_file
from jobs.models import Job

from .ssh_server import SSHServer

ECDSA, OTHER_ECDSA = paramiko.ECDSAKey.generate(), paramiko.ECDSAKey.generate()
RSA = paramiko.RSAKey.generate(2048)
PASSWORD = "fictional-password"


def private_pem(key, passphrase=None):
    out = io.StringIO()
    key.write_private_key(out, passphrase)
    return out.getvalue()


@pytest.fixture
def ssh_server():
    servers = []

    def start(*keys, **options):
        servers.append(SSHServer(*keys or [ECDSA], **options))
        return servers[-1]

    yield start
    for server in servers:
        server.close()


@pytest.fixture
def profile(db):
    return SSHProfile.objects.create(
        name="Main", username="guard", auth_type="password", encrypted_secret=encrypt(PASSWORD)
    )


@pytest.fixture
def add(profile):
    """Register a running SSH server, with an approved host key or not."""

    def create(ssh_server, approved=None, **fields):
        key = f"{approved.get_name()} {approved.get_base64()}" if approved else ""
        fields = {"profile": profile, "host_key": key, **fields}
        return Server.objects.create(
            name="web-1", address="127.0.0.1", port=ssh_server.port, **fields
        )

    return create


@pytest.fixture
def own_client(client, make_user):
    client.force_login(make_user("mia", Role.ADMIN))
    return client


def run(client, server):
    response = client.post(f"/servers/{server.pk}/test/", follow=True)
    assert response.status_code == 200
    server.refresh_from_db()
    return server.connection_status


# Rules


def test_fingerprint_matches_ssh_keygen():
    # Output of ssh-keygen -lf for this public key.
    key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
    assert fingerprint(key) == "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA"
    assert fingerprint("") == ""


@pytest.mark.parametrize(
    ("key", "path"),
    [
        ("ssh-ed25519 x", "/etc/ssh/ssh_host_ed25519_key.pub"),
        ("ecdsa-sha2-nistp256 x", "/etc/ssh/ssh_host_ecdsa_key.pub"),
        ("ssh-rsa x", "/etc/ssh/ssh_host_rsa_key.pub"),
        ("other x", ""),
        ("", ""),
    ],
)
def test_host_key_file(key, path):
    assert host_key_file(key) == path


# Host key


def test_nothing_is_sent_before_approval_then_login_works(admin_client, ssh_server, add):
    remote = ssh_server()
    server = add(remote)
    assert run(admin_client, server) == Status.HOST_KEY_NEW
    assert run(admin_client, server) == Status.HOST_KEY_NEW
    assert remote.attempts == [] and server.last_contact is None

    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert server.pending_fingerprint in page
    data = {"fingerprint": server.pending_fingerprint}
    admin_client.post(f"/servers/{server.pk}/approve/", data)
    entry = AuditEntry.objects.first()
    assert (entry.author_name, entry.action) == ("alice", "host key approved")
    assert remote.attempts == []

    assert run(admin_client, server) == Status.OK
    assert remote.attempts == [("password", "guard")]
    assert remote.commands == [b"true"]
    assert server.last_contact is not None


def test_changed_key_blocks_the_connection_until_approved(admin_client, ssh_server, add):
    remote = ssh_server(OTHER_ECDSA)
    server = add(remote, approved=ECDSA)
    old = server.fingerprint
    for _ in range(2):
        assert run(admin_client, server) == Status.HOST_KEY_CHANGED
    assert remote.attempts == [] and server.fingerprint == old
    assert AuditEntry.objects.filter(action="host key change detected").count() == 1

    data = {"fingerprint": server.pending_fingerprint}
    admin_client.post(f"/servers/{server.pk}/approve/", data)
    assert AuditEntry.objects.first().details == {"host key": [old, data["fingerprint"]]}
    assert run(admin_client, server) == Status.OK


def test_another_type_of_key_is_a_change(own_client, ssh_server, add):
    remote = ssh_server(RSA)
    server = add(remote, approved=ECDSA)
    assert run(own_client, server) == Status.HOST_KEY_CHANGED
    assert remote.attempts == []
    assert server.pending_host_key.startswith("ssh-rsa ")


def test_the_approved_type_is_requested_from_a_server_with_several_keys(
    own_client, ssh_server, add
):
    # Without it, the server would present its ECDSA key.
    assert run(own_client, add(ssh_server(ECDSA, RSA), approved=RSA)) == Status.OK


def test_the_original_key_coming_back_clears_the_pending_one(own_client, ssh_server, add):
    remote = ssh_server(OTHER_ECDSA)
    server = add(remote, approved=ECDSA)
    run(own_client, server)
    remote.host_keys = [ECDSA]
    assert run(own_client, server) == Status.OK
    assert server.pending_host_key == ""


def test_only_the_displayed_key_can_be_approved(admin_client, ssh_server, add):
    remote = ssh_server()
    server = add(remote)
    run(admin_client, server)
    seen = server.pending_fingerprint
    remote.host_keys = [OTHER_ECDSA]
    run(admin_client, server)
    for value in (seen, ""):
        response = admin_client.post(
            f"/servers/{server.pk}/approve/", {"fingerprint": value}, follow=True
        )
        assert b"Nothing was approved" in response.content
    server.refresh_from_db()
    assert server.host_key == ""


@pytest.mark.parametrize("change", [{"address": "192.0.2.2"}, {"port": "2222"}])
def test_changing_the_address_or_port_revokes_the_approval(own_client, ssh_server, add, change):
    server = add(ssh_server(), approved=ECDSA, connection_status=Status.OK)
    url = f"/servers/{server.pk}/edit/"
    data = {"name": "web-1", "address": server.address, "port": server.port, "notes": "x"}
    own_client.post(url, data)
    server.refresh_from_db()
    assert server.host_key and server.connection_status == Status.OK

    old = server.fingerprint
    own_client.post(url, {**data, **change})
    server.refresh_from_db()
    assert (server.host_key, server.connection_status) == ("", "")
    assert AuditEntry.objects.first().details["host key"] == [old, ""]


# First contact with a private key


@pytest.fixture
def key_profile(db):
    return SSHProfile.objects.create(
        name="Key", username="guard", auth_type="key", encrypted_secret=encrypt(private_pem(RSA))
    )


def test_private_key_accepts_the_first_host_key(own_client, ssh_server, add, key_profile):
    server = add(ssh_server(public_key=RSA), profile=key_profile)
    assert run(own_client, server) == Status.OK
    assert server.host_key_is_automatic and server.pending_host_key == ""
    entries = AuditEntry.objects.filter(action="host key accepted at first contact")
    assert [entry.details for entry in entries] == [{"host key": server.fingerprint}]


def test_private_key_does_not_accept_a_changed_host_key(own_client, ssh_server, add, key_profile):
    remote = ssh_server(public_key=RSA)
    server = add(remote, profile=key_profile)
    run(own_client, server)
    accepted, attempts = server.host_key, len(remote.attempts)
    remote.host_keys = [OTHER_ECDSA]
    for _ in range(2):
        assert run(own_client, server) == Status.HOST_KEY_CHANGED
    assert server.host_key == accepted and len(remote.attempts) == attempts


def test_password_is_not_sent_to_a_key_accepted_automatically(
    admin_client, ssh_server, add, key_profile, profile
):
    remote = ssh_server(public_key=RSA)
    server = add(remote, profile=key_profile)
    run(admin_client, server)
    Server.objects.update(profile=profile)
    assert run(admin_client, server) == Status.HOST_KEY_NEW
    assert ("password", "guard") not in remote.attempts

    data = {"fingerprint": server.pending_fingerprint}
    admin_client.post(f"/servers/{server.pk}/approve/", data)
    assert run(admin_client, server) == Status.OK
    assert not server.host_key_is_automatic


def test_draft_with_a_private_key(own_client, ssh_server, key_profile, profile):
    remote = ssh_server(public_key=RSA)
    data = {"name": "web-1", "address": "127.0.0.1", "port": remote.port, "action": "test"}
    response = own_client.post("/servers/new/", {**data, "profile": key_profile.pk})
    assert response.context["draft"].connection_status == Status.OK
    response = own_client.post("/servers/new/", {**data, "profile": profile.pk})
    assert response.context["draft"].connection_status == Status.HOST_KEY_NEW
    assert ("password", "guard") not in remote.attempts

    own_client.post("/servers/new/", {**data, "profile": key_profile.pk})
    data.pop("action")
    own_client.post("/servers/new/", {**data, "profile": key_profile.pk})
    server = Server.objects.get()
    assert server.host_key_is_automatic and server.pending_host_key == ""
    assert server.connection_status == Status.OK


def test_draft_with_a_private_key_does_not_accept_a_changed_host_key(
    own_client, ssh_server, key_profile
):
    remote = ssh_server(public_key=RSA)
    data = {"name": "web-1", "address": "127.0.0.1", "port": remote.port}
    data["profile"] = key_profile.pk
    own_client.post("/servers/new/", {**data, "action": "test"})
    attempts = len(remote.attempts)
    remote.host_keys = [OTHER_ECDSA]
    for _ in range(2):
        response = own_client.post("/servers/new/", {**data, "action": "test"})
        assert response.context["draft"].connection_status == Status.HOST_KEY_CHANGED
    own_client.post("/servers/new/", data)
    server = Server.objects.get()
    assert server.has_changed_key
    assert run(own_client, server) == Status.HOST_KEY_CHANGED
    assert len(remote.attempts) == attempts


# Several approvals at once


def test_several_keys_are_approved_at_once(admin_client, profile):
    first, second = (f"{key.get_name()} {key.get_base64()}" for key in (ECDSA, OTHER_ECDSA))

    def create(name, **fields):
        return Server.objects.create(name=name, address="192.0.2.1", **fields)

    new = [create(f"web-{i}", pending_host_key=first) for i in range(3)]
    changed = create("web-9", host_key=first, pending_host_key=second)
    assert b"Host keys to approve: 4" in admin_client.get("/servers/").content

    page = admin_client.get("/servers/host-keys/").content.decode()
    values = [f"{server.pk}:{server.pending_fingerprint}" for server in new]
    assert all(
        f'value="{value}" aria-label="Approve {s}">' in page
        for value, s in zip(values, new, strict=True)
    )
    assert " checked" not in page  # nothing is approved without a choice
    admin_client.post("/servers/host-keys/", {})
    assert not Server.objects.filter(pending_host_key="").exists()

    # The key of the last one changes after the page was displayed.
    Server.objects.filter(pk=new[2].pk).update(pending_host_key=second)
    data = {"key": [*values, "x:y", "999999:z"]}
    response = admin_client.post("/servers/host-keys/", data, follow=True)
    assert b"Host keys approved: 2." in response.content
    assert b"has changed: 3." in response.content
    keys = Server.objects.order_by("name").values_list("host_key", flat=True)
    assert list(keys) == [first, first, "", first]
    changed.refresh_from_db()
    assert changed.pending_host_key == second
    assert AuditEntry.objects.filter(action="host key approved").count() == 2


# Results


def test_private_key_login(own_client, ssh_server, add, profile):
    key = paramiko.RSAKey.generate(2048)
    profile.auth_type = "key"
    profile.encrypted_secret = encrypt(private_pem(key, "fictional-passphrase"))
    profile.encrypted_passphrase = encrypt("fictional-passphrase")
    profile.save()
    remote = ssh_server(public_key=key)
    server = add(remote, approved=ECDSA)
    assert run(own_client, server) == Status.OK

    attempts = len(remote.attempts)
    for passphrase in ("wrong", ""):
        profile.encrypted_passphrase = passphrase and encrypt(passphrase)
        profile.save()
        assert run(own_client, server) == Status.BAD_SECRET
    assert len(remote.attempts) == attempts


def openssh_ed25519(passphrase=None):
    if passphrase:
        protection = serialization.BestAvailableEncryption(passphrase.encode())
    else:
        protection = serialization.NoEncryption()
    return (
        Ed25519PrivateKey.generate()
        .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, protection)
        .decode()
    )


@pytest.mark.parametrize("passphrase", ["", "fictional-passphrase"])
def test_openssh_format_keys_are_read(passphrase):
    credentials = ssh.Credentials(
        "guard", private_key=openssh_ed25519(passphrase), passphrase=passphrase
    )
    assert ssh._load_key(credentials).get_name() == "ssh-ed25519"


def test_failure_keeps_the_date_of_the_last_contact(own_client, ssh_server, add, profile):
    remote = ssh_server()
    server = add(remote, approved=ECDSA)
    assert run(own_client, server) == Status.OK
    contact = server.last_contact

    profile.encrypted_secret = encrypt("wrong-password")
    profile.save()
    assert run(own_client, server) == Status.AUTH_FAILED
    assert server.last_contact == contact and server.tested_at > contact
    remote.close()
    assert run(own_client, server) == Status.UNREACHABLE
    assert server.last_contact == contact


@pytest.mark.parametrize("exit_status", [1, None])
def test_account_that_cannot_run_commands(own_client, ssh_server, add, exit_status):
    server = add(ssh_server(exit_status=exit_status), approved=ECDSA)
    assert run(own_client, server) == Status.COMMAND_FAILED


def test_server_without_profile(own_client, ssh_server, add):
    remote = ssh_server()
    server = add(remote, approved=ECDSA, profile=None)
    assert run(own_client, server) == Status.NO_PROFILE
    assert remote.attempts == []


@pytest.mark.parametrize("approved", [ECDSA, OTHER_ECDSA, None])
def test_nothing_is_contacted_without_a_profile(admin_client, monkeypatch, approved, db):
    def fail(*args, **kwargs):
        raise AssertionError("contacted")

    monkeypatch.setattr(socket, "create_connection", fail)
    key = f"{approved.get_name()} {approved.get_base64()}" if approved else ""
    values = {"address": "192.0.2.1", "host_key": key, "pending_host_key": "ssh-ed25519 AAAA"}
    server = Server.objects.create(name="web-1", **values)
    assert run(admin_client, server) == Status.NO_PROFILE
    # The key was not verified: the one that waits for a decision still does.
    assert server.pending_host_key == "ssh-ed25519 AAAA" and server.last_contact is None
    for type_, handler in (("collect", collect), ("discover", discovery)):
        job = Job.objects.create(type=type_, server=server, status="running")
        status, message = handler.run(job)
        assert status == Job.Status.FAILED and "No SSH profile" in message
    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert "This server was not contacted" in page


def test_a_draft_without_a_profile_contacts_nothing(own_client, ssh_server, db):
    remote = ssh_server()
    data = {"name": "web-1", "address": "127.0.0.1", "port": remote.port, "action": "test"}
    response = own_client.post("/servers/new/", data)
    draft = response.context["draft"]
    # The key of the server was not even asked for.
    assert draft.connection_status == Status.NO_PROFILE and draft.pending_host_key == ""


def test_a_changed_key_is_still_told_without_a_profile(admin_client, db):
    values = {"address": "192.0.2.1", "host_key": "ssh-ed25519 AAAA"}
    values |= {"pending_host_key": "ssh-ed25519 BBBB", "connection_status": Status.HOST_KEY_CHANGED}
    server = Server.objects.create(name="web-1", **values)
    assert run(admin_client, server) == Status.HOST_KEY_CHANGED
    assert server.has_changed_key and server.pending_host_key == "ssh-ed25519 BBBB"


def test_lost_encryption_key(own_client, ssh_server, add, settings):
    remote = ssh_server()
    server = add(remote, approved=ECDSA)
    settings.ENCRYPTION_KEYS = parse_keys("x" * 43)
    assert run(own_client, server) == Status.BAD_SECRET
    assert remote.attempts == []


def test_suspended_server_is_not_contacted(own_client, ssh_server, add):
    remote = ssh_server()
    server = add(remote, is_suspended=True)
    assert run(own_client, server) == ""
    assert remote.transports == []


def test_unknown_name_is_not_reported_as_unreachable(monkeypatch):
    def fail(*args, **kwargs):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket, "create_connection", fail)
    target = ssh.Target("web-1", 22, "", True, lambda: None)
    assert ssh.check(target) == (Status.UNKNOWN_NAME, "")


def test_something_other_than_ssh():
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        target = ssh.Target("127.0.0.1", port, "", True, lambda: None)
        start = time.monotonic()
        # The connection is accepted by the system, then nothing answers.
        assert ssh.check(target, seconds=1) == (Status.TIMEOUT, "")
        assert time.monotonic() - start < 3


def test_result_is_dropped_if_the_server_changed_meanwhile(admin, ssh_server, add, monkeypatch):
    server = add(ssh_server())
    check = ssh.check

    def slow_check(target):
        result = check(target)
        Server.objects.update(address="192.0.2.2")
        return result

    monkeypatch.setattr(ssh, "check", slow_check)
    assert services.test_connection(admin, server) is None
    server.refresh_from_db()
    assert server.pending_host_key == ""


# Test from the list


def test_test_from_the_list_comes_back_to_the_same_filters(own_client, ssh_server, add):
    server = add(ssh_server(), approved=ECDSA)
    page = own_client.get("/servers/?q=web").content.decode()
    assert f'action="/servers/{server.pk}/test/"' in page and 'value="/servers/?q=web"' in page
    response = own_client.post(
        f"/servers/{server.pk}/test/", {"next": "/servers/?q=web"}, follow=True
    )
    assert response.redirect_chain == [("/servers/?q=web", 302)]
    assert b"web-1: connection successful" in response.content


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example/", "javascript:x"])
def test_test_never_redirects_to_another_site(own_client, ssh_server, add, target):
    url = f"/servers/{add(ssh_server()).pk}/"
    assert own_client.post(url + "test/", {"next": target})["Location"] == url


def test_list_has_no_button_for_a_viewer_or_a_suspended_server(client, make_user, db):
    server = Server.objects.create(name="web-1", address="192.0.2.1")
    client.force_login(make_user("vic"))
    assert "/test/" not in client.get("/servers/").content.decode()
    client.force_login(make_user("mia", Role.ADMIN))
    assert "/test/" in client.get("/servers/").content.decode()
    Server.objects.filter(pk=server.pk).update(is_suspended=True)
    assert "/test/" not in client.get("/servers/").content.decode()


# Test before saving


def new_server(remote, profile, **fields):
    return {"address": "127.0.0.1", "port": remote.port, "profile": profile.pk, **fields}


def test_admin_tests_then_saves(admin_client, ssh_server, profile):
    remote = ssh_server()
    data = new_server(remote, profile)
    response = admin_client.post("/servers/new/", {**data, "action": "test"})  # no name yet
    draft = response.context["draft"]
    assert draft.connection_status == Status.HOST_KEY_NEW and not response.context["form"].errors
    assert remote.attempts == [] and draft.pending_fingerprint in response.content.decode()

    approval = {**data, "action": "approve", "fingerprint": draft.pending_fingerprint}
    response = admin_client.post("/servers/new/", approval)
    assert response.context["draft"].connection_status == Status.OK
    assert remote.attempts == [("password", "guard")]
    assert not Server.objects.exists()
    entry = AuditEntry.objects.first()
    assert (entry.action, entry.details["host key"]) == (
        "host key approved",
        draft.pending_fingerprint,
    )

    invalid = admin_client.post("/servers/new/", data)  # still no name: the test is kept
    assert invalid.context["draft"].host_key
    admin_client.post("/servers/new/", {**data, "name": "web-1"})
    server = Server.objects.get()
    assert (server.fingerprint, server.connection_status) == (draft.pending_fingerprint, Status.OK)
    assert server.last_contact is not None
    assert run(admin_client, server) == Status.OK


def test_key_that_is_not_approved_waits(own_client, ssh_server, profile):
    remote = ssh_server()
    data = new_server(remote, profile, name="web-1")
    draft = own_client.post("/servers/new/", {**data, "action": "test"}).context["draft"]
    assert remote.attempts == []
    own_client.post("/servers/new/", data)
    server = Server.objects.get()
    assert (server.host_key, server.pending_fingerprint) == ("", draft.pending_fingerprint)
    assert server.connection_status == Status.HOST_KEY_NEW


def test_approval_is_not_carried_to_another_address(admin_client, ssh_server, profile):
    first, second = ssh_server(), ssh_server(OTHER_ECDSA)
    data = new_server(first, profile, name="web-1")
    draft = admin_client.post("/servers/new/", {**data, "action": "test"}).context["draft"]
    approval = {"action": "approve", "fingerprint": draft.pending_fingerprint}
    admin_client.post("/servers/new/", {**data, **approval})

    other = {**data, "port": second.port}
    response = admin_client.post("/servers/new/", {**other, **approval})
    assert b"Nothing was approved" in response.content
    response = admin_client.post("/servers/new/", {**other, "action": "test"})
    assert response.context["draft"].connection_status == Status.HOST_KEY_NEW
    assert second.attempts == []

    admin_client.post("/servers/new/", {**data, **approval, "action": "test"})
    admin_client.post("/servers/new/", {**other, "host_key": "ssh-rsa AAAA"})
    server = Server.objects.get()
    assert (server.host_key, server.pending_host_key, server.connection_status) == ("", "", "")


def test_draft_with_an_invalid_address_contacts_nothing(own_client, db):
    data = {"address": "192.0.2.300", "port": "22", "action": "test"}
    response = own_client.post("/servers/new/", data)
    assert list(response.context["form"].errors) == ["address"]
    assert response.context["draft"] is None


def test_buttons_of_the_form(admin_client, ssh_server, profile):
    """The Enter key presses the first button; an empty name must not block a test."""
    data = new_server(ssh_server(), profile, action="test")
    page = admin_client.post("/servers/new/", data).content.decode()
    assert page.count("formnovalidate") == 2
    form = page[page.index('id="edit-form"') :]
    assert form.index('value="collect"') < form.index('value="save"') < form.index('value="test"')


def test_credentials_are_not_shown_in_a_traceback():
    credentials = ssh.Credentials("guard", "secret-1", "secret-2", "secret-3")
    assert "secret" not in repr(credentials)


def test_viewer_sees_the_result_without_the_buttons(client, make_user, ssh_server, add):
    server = add(ssh_server(), pending_host_key=f"{ECDSA.get_name()} {ECDSA.get_base64()}")
    client.force_login(make_user("vic"))
    content = client.get(f"/servers/{server.pk}/").content.decode()
    assert server.pending_fingerprint in content
    assert "/test/" not in content and "/approve/" not in content
