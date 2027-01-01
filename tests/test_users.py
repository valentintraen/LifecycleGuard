import threading

import pytest
from django.core.management import call_command
from django.db import connection
from django.test import Client

from accounts import services
from accounts.models import User
from accounts.roles import Role
from audit.models import AuditEntry, describe

from .conftest import PASSWORD

NEW = "another-long-passphrase"
LAST_ADMIN = b"last active admin"


def last_entry():
    entry = AuditEntry.objects.first()
    return entry.author_name, entry.action, entry.object_name, entry.details


def test_create_then_first_login(admin_client):
    data = {"username": "Bob", "role": "manager", "password1": NEW, "password2": NEW}
    assert admin_client.post("/users/new/", data)["Location"] == "/users/"
    assert last_entry() == ("alice", "user created", "bob", {"role": "manager"})

    bob = Client()
    bob.post("/login/", {"username": "bob", "password": NEW})
    assert bob.get("/")["Location"] == "/account/password/"
    same = {"old_password": NEW, "new_password1": NEW, "new_password2": NEW}
    assert b"different from the current one" in bob.post("/account/password/", same).content
    data = {"old_password": NEW, "new_password1": PASSWORD, "new_password2": PASSWORD}
    assert bob.post("/account/password/", data)["Location"] == "/"
    assert last_entry() == ("bob", "password changed", "bob", {})
    assert bob.get("/").status_code == 200


def test_username_is_unique_whatever_the_case(admin_client):
    data = {"username": "ALICE", "role": "viewer", "password1": NEW, "password2": NEW}
    assert b"already exists" in admin_client.post("/users/new/", data).content


@pytest.mark.parametrize("password", ["short", "123456789012", "password1234"])
def test_weak_password_is_refused(admin_client, password):
    data = {"username": "bob", "role": "viewer", "password1": password, "password2": password}
    assert admin_client.post("/users/new/", data).status_code == 200
    assert not User.objects.filter(username="bob").exists()


def test_edit_is_logged_only_when_something_changes(admin_client, make_user):
    bob = make_user("bob")
    url = f"/users/{bob.pk}/"
    count = AuditEntry.objects.count()
    admin_client.post(url, {"role": "viewer", "is_active": "on"})
    assert AuditEntry.objects.count() == count
    admin_client.post(url, {"role": "manager"})
    changes = {"role": ["viewer", "manager"], "is_active": [True, False]}
    assert last_entry() == ("alice", "user updated", "bob", changes)


@pytest.mark.parametrize(
    ("path", "data"),
    [
        ("delete/", {}),
        ("", {"role": "admin"}),  # disabled
        ("", {"role": "manager", "is_active": "on"}),  # demoted
    ],
)
def test_last_admin_is_protected(admin_client, admin, make_user, path, data):
    make_user("off", Role.ADMIN, is_active=False)  # does not count
    response = admin_client.post(f"/users/{admin.pk}/{path}", data)
    assert LAST_ADMIN in response.content
    admin.refresh_from_db()
    assert (admin.role, admin.is_active) == (Role.ADMIN, True)

    make_user("carol", Role.ADMIN)
    assert admin_client.post(f"/users/{admin.pk}/{path}", data).status_code == 302


@pytest.mark.django_db(transaction=True)
def test_two_admins_cannot_demote_each_other(make_user):
    users = [make_user("alice", Role.ADMIN), make_user("carol", Role.ADMIN)]
    barrier, refused = threading.Barrier(2), []

    def demote(author, target):
        try:
            barrier.wait(timeout=10)
            services.update_user(author, target.pk, role=Role.VIEWER, is_active=True)
        except services.LastAdminError:
            refused.append(target)
        finally:
            connection.close()

    threads = [threading.Thread(target=demote, args=pair) for pair in (users, users[::-1])]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)
    assert len(refused) == 1
    assert User.objects.filter(role=Role.ADMIN).count() == 1


def test_disabling_or_resetting_ends_sessions(admin_client, make_user):
    bob = make_user("bob")
    session = Client()
    session.force_login(bob)
    data = {"new_password1": NEW, "new_password2": NEW}
    admin_client.post(f"/users/{bob.pk}/password/", data)
    assert session.get("/")["Location"] == "/login/?next=/"

    bob.refresh_from_db()
    assert bob.must_change_password
    session.force_login(bob)
    admin_client.post(f"/users/{bob.pk}/", {"role": "viewer"})
    assert session.get("/")["Location"] == "/login/?next=/"


def test_unlock(admin_client, make_user):
    bob = make_user("bob")
    for _ in range(5):
        Client().post("/login/", {"username": "bob", "password": "wrong"})
    assert b"Locked" in admin_client.get("/users/").content
    admin_client.post(f"/users/{bob.pk}/unlock/")
    assert last_entry() == ("alice", "account unlocked", "bob", {})
    assert Client().post("/login/", {"username": "bob", "password": PASSWORD}).status_code == 302


def test_log_survives_the_deletion_of_its_author(admin_client, admin, make_user):
    make_user("carol", Role.ADMIN)
    admin_client.post(f"/users/{admin.pk}/delete/")
    assert last_entry() == ("alice", "user deleted", "alice", {"role": "admin"})
    assert AuditEntry.objects.first().author is None


def test_no_password_in_the_audit_log(admin_client, make_user):
    bob = make_user("bob")
    secrets = [NEW, "typed-by-mistake", PASSWORD]
    data = {"username": "dave", "role": "viewer", "password1": NEW, "password2": NEW}
    admin_client.post("/users/new/", data)
    admin_client.post(f"/users/{bob.pk}/password/", {"new_password1": NEW, "new_password2": NEW})
    visitor = Client()
    visitor.post("/login/", {"username": "bob", "password": "typed-by-mistake"})
    visitor.post("/login/", {"username": "typed-by-mistake", "password": "x"})
    visitor.post("/login/", {"username": "bob", "password": NEW})
    data = {"old_password": NEW, "new_password1": PASSWORD, "new_password2": PASSWORD}
    visitor.post("/account/password/", data)

    bob.refresh_from_db()
    log = str(list(AuditEntry.objects.values()))
    actions = set(AuditEntry.objects.values_list("action", flat=True))
    assert {"user created", "temporary password set", "login failed", "password changed"} <= actions
    assert not [secret for secret in [*secrets, bob.password] if secret in log]


@pytest.mark.django_db
def test_first_admin_from_the_command_line(monkeypatch):
    monkeypatch.setenv("DJANGO_SUPERUSER_PASSWORD", NEW)
    call_command("createsuperuser", username="Alice", interactive=False)
    user = User.objects.get()
    assert (user.username, user.role, user.must_change_password) == ("alice", Role.ADMIN, False)
    assert user.check_password(NEW)
    assert last_entry() == ("", "user created", "alice", {"role": "admin"})


def test_audit_page(admin_client, make_user):
    make_user("bob")
    bob = User.objects.get(username="bob")
    services.update_user(None, bob.pk, role=Role.MANAGER, is_active=True)
    assert "role: viewer → manager" in admin_client.get("/audit/").content.decode()


def test_describe():
    assert describe({"role": "admin", "active": [True, False]}) == [
        "role: admin",
        "active: True → False",
    ]
