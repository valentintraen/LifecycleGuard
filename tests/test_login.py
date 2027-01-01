import logging
from datetime import timedelta

import pytest
from django.utils import timezone

from accounts.models import User
from audit.models import AuditEntry

from .conftest import PASSWORD


def login(client, username="bob", password=PASSWORD):
    return client.post("/login/", {"username": username, "password": password})


def fail(client, times, username="bob"):
    for _ in range(times):
        response = login(client, username, "wrong-password")
        assert response.status_code == 200
    return response


def test_login_ignores_case(client, make_user):
    make_user("bob")
    assert login(client, "BOB")["Location"] == "/"


def test_fifth_failure_locks_even_with_the_right_password(client, make_user):
    make_user("bob")
    fail(client, 5)
    assert login(client).status_code == 200
    assert "_auth_user_id" not in client.session
    assert AuditEntry.objects.filter(action="account locked", object_name="bob").count() == 1


def test_success_resets_the_count(client, make_user):
    make_user("bob")
    fail(client, 4)
    assert login(client).status_code == 302
    client.logout()
    fail(client, 4)
    assert login(client).status_code == 302


def test_lock_expires_and_is_not_extended_by_attempts(client, make_user):
    user = make_user("bob")
    fail(client, 5)
    user.refresh_from_db()
    end = user.locked_until
    fail(client, 3)
    user.refresh_from_db()
    assert user.locked_until == end
    User.objects.update(locked_until=timezone.now() - timedelta(seconds=1))
    assert login(client).status_code == 302


def test_refusals_look_the_same(client, make_user):
    make_user("bob")
    make_user("off", is_active=False)
    errors = [
        login(client, "nobody").context["form"].non_field_errors(),
        login(client, "off").context["form"].non_field_errors(),
        fail(client, 1).context["form"].non_field_errors(),
        fail(client, 5).context["form"].non_field_errors(),
    ]
    assert errors[0] and all(error == errors[0] for error in errors)


def test_password_typed_as_username_is_not_recorded(client, db, caplog):
    with caplog.at_level(logging.DEBUG):
        login(client, "my-secret-password", "x")
    assert "unknown username" in caplog.text
    # The database logger, active only here, prints every query.
    assert not [
        r
        for r in caplog.records
        if r.name != "django.db.backends" and "my-secret" in r.getMessage()
    ]
    assert not AuditEntry.objects.exists()


@pytest.mark.parametrize("target", ["https://evil.example/", "//evil.example/"])
def test_no_redirect_to_another_site(client, make_user, target):
    make_user("bob")
    data = {"username": "bob", "password": PASSWORD, "next": target}
    assert client.post("/login/", data)["Location"] == "/"


def test_logout(client, make_user):
    client.force_login(make_user("bob"))
    assert client.post("/logout/")["Location"] == "/login/"
    assert client.get("/")["Location"] == "/login/?next=/"
