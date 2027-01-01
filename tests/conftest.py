import socket

import paramiko
import pytest

from accounts import scope
from accounts.models import User
from accounts.roles import Role
from config.crypto import encrypt
from config_store import addresses
from inventory.models import Server, SSHProfile

from .ssh_server import SSHServer

PASSWORD = "correct-horse-battery"
HOST_KEY = paramiko.ECDSAKey.generate()


@pytest.fixture(autouse=True)
def fast_passwords(settings):
    settings.PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Only this machine can be contacted."""
    connect = socket.create_connection

    def guarded(address, *args, **kwargs):
        if address[0] != "127.0.0.1":
            raise OSError(f"network access in a test: {address[0]}")
        return connect(address, *args, **kwargs)

    monkeypatch.setattr(socket, "create_connection", guarded)
    find = addresses.resolve

    def resolve(host, *args):
        try:
            return find(host, 443, socket.AI_NUMERICHOST)
        except OSError:
            if args[1:]:  # only an address was asked for
                raise
            return ["127.0.0.1" if host == "localhost" else "192.0.2.10"]

    monkeypatch.setattr(addresses, "resolve", resolve)


def pytest_configure(config):
    config.addinivalue_line("markers", "tag_rights: the accounts only see what their tags give")


@pytest.fixture(autouse=True)
def every_server_is_visible(request, monkeypatch):
    """Most tests are not about the rights by tag: see test_scope.py, that never uses this."""
    if not request.node.get_closest_marker("tag_rights"):
        monkeypatch.setattr(scope, "tags_of", lambda holder: None)


@pytest.fixture
def make_user(db):
    def make(username, role=Role.VIEWER, **fields):
        user = User(username=username, role=role, **fields)
        user.set_password(PASSWORD)
        user.save()
        return user

    return make


@pytest.fixture
def admin(make_user):
    return make_user("alice", Role.ADMIN)


@pytest.fixture
def admin_client(client, admin):
    client.force_login(admin)
    return client


@pytest.fixture
def remote_server(db):
    """A server with an approved host key, whose replies are given by the test."""
    started = []

    def start(replies):
        remote = SSHServer(HOST_KEY, replies=replies)
        started.append(remote)
        profile = SSHProfile.objects.create(
            name="Main",
            username="guard",
            auth_type="password",
            encrypted_secret=encrypt("fictional-password"),
        )
        return Server.objects.create(
            name="web-1",
            address="127.0.0.1",
            port=remote.port,
            profile=profile,
            host_key=f"{HOST_KEY.get_name()} {HOST_KEY.get_base64()}",
        )

    yield start
    for remote in started:
        remote.close()
