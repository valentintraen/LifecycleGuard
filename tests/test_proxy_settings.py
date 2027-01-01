import logging

import pytest

from audit.models import AuditEntry
from config.crypto import encrypt
from config_store.internet import InternetError, Proxy
from config_store.models import OutboundProxy
from config_store.rules import parse_proxy_address
from config_store.services import outbound_proxy

URL = "/settings/internet/"
SECRET = "fictional-password"
STORED = {"address": "http://proxy.example.com:3128", "username": "bob"}
RETYPE = "Enter the password again"
CLEAR_TEXT = "in clear text"


@pytest.fixture
def stored(admin_client):
    admin_client.post(URL, STORED | {"password": SECRET})
    AuditEntry.objects.all().delete()
    return OutboundProxy.objects.get()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("http://proxy.example.com:3128", "http://proxy.example.com:3128"),
        (" HTTP://Proxy.Example.com:3128/ ", "http://proxy.example.com:3128"),
        ("http://192.0.2.1:8080", "http://192.0.2.1:8080"),
        ("http://[2001:DB8::1]:8080", "http://[2001:db8::1]:8080"),
    ],
)
def test_valid_addresses(text, expected):
    assert parse_proxy_address(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "proxy.example.com:3128",
        "https://proxy.example.com:3128",
        "socks5://proxy.example.com:3128",
        "http://proxy.example.com",
        "http://proxy.example.com:0",
        "http://proxy.example.com:70000",
        "http://proxy.example.com:x",
        "http://bob:secret@proxy.example.com:3128",
        "http://proxy.example.com:3128/path",
        "http://proxy.example.com:3128?a=b",
        "http://pro xy:3128",
        "http://proxy\n.example.com:3128",
        "http://:3128",
        "http://[::1:3128",
        "http://a_b;id:3128",
    ],
)
def test_invalid_addresses(text):
    with pytest.raises(ValueError):
        parse_proxy_address(text)


def test_secret_is_encrypted_and_never_displayed(admin_client, stored, caplog):
    caplog.set_level(logging.DEBUG)
    assert SECRET not in stored.encrypted_password and stored.encrypted_password
    assert outbound_proxy() == Proxy("proxy.example.com", 3128, "bob", SECRET)
    assert SECRET not in admin_client.get(URL).content.decode()
    # Even when the form is displayed again with an error.
    response = admin_client.post(URL, {"address": "x", "username": "bob", "password": SECRET})
    assert response.status_code == 200 and SECRET not in response.content.decode()
    assert SECRET not in caplog.text


def test_audit_log_never_contains_the_password(admin_client):
    admin_client.post(URL, STORED | {"password": SECRET})
    [entry] = AuditEntry.objects.exclude(object_type="user")
    assert entry.details == STORED | {"password": "set"}


def test_password_is_kept_when_nothing_else_changes(admin_client, stored):
    response = admin_client.post(URL, STORED)
    assert response.status_code == 302 and outbound_proxy().password == SECRET
    assert not AuditEntry.objects.exists()
    # The same address, written otherwise.
    admin_client.post(URL, STORED | {"address": "HTTP://PROXY.example.com:3128/"})
    assert outbound_proxy().password == SECRET


@pytest.mark.parametrize(
    "change",
    [
        {"address": "http://other.example.com:3128"},
        {"address": "http://proxy.example.com:3129"},
        {"username": "eve"},
        {"username": "Bob"},
        {"address": "http://other.example.com:3128", "username": "eve"},
    ],
)
def test_password_is_entered_again_for_another_proxy_or_user(admin_client, stored, change):
    response = admin_client.post(URL, STORED | change)
    assert response.status_code == 200 and RETYPE in response.content.decode()
    # Nothing changed: the former password is still only for the former proxy.
    assert outbound_proxy() == Proxy("proxy.example.com", 3128, "bob", SECRET)
    assert not AuditEntry.objects.exists()

    response = admin_client.post(URL, STORED | change | {"password": "another-password"})
    assert response.status_code == 302
    assert outbound_proxy().password == "another-password"


def test_former_password_does_not_come_back(admin_client, stored):
    """Neither by removing the user, nor by going through another address."""
    admin_client.post(URL, {"address": STORED["address"], "username": ""})
    assert outbound_proxy() == Proxy("proxy.example.com", 3128)
    assert OutboundProxy.objects.get().encrypted_password == ""
    assert AuditEntry.objects.get().details["password"] == "removed"
    assert RETYPE not in admin_client.get(URL).content.decode()
    response = admin_client.post(URL, STORED)
    assert response.status_code == 200 and outbound_proxy().password == ""


def test_removing_the_address_erases_everything(admin_client, stored):
    response = admin_client.post(URL, {"address": "", "username": "bob", "password": ""})
    assert response.status_code == 200  # a user without a proxy is a mistake
    admin_client.post(URL, {"address": "", "username": "", "password": ""})
    assert outbound_proxy() is None
    assert OutboundProxy.objects.get().encrypted_password == ""


@pytest.mark.parametrize(
    "data",
    [
        {"address": "", "username": "", "password": SECRET},
        {"address": STORED["address"], "username": "", "password": SECRET},
        {"address": STORED["address"], "username": "bob", "password": ""},
        {"address": STORED["address"], "username": "b:ob", "password": SECRET},
        {"address": STORED["address"], "username": "b\nob", "password": SECRET},
    ],
)
def test_incomplete_settings_are_refused(admin_client, data):
    assert admin_client.post(URL, data).status_code == 200
    assert not OutboundProxy.objects.exists()


def test_warning_about_a_password_in_clear_text(admin_client):
    # Before the password is typed.
    assert CLEAR_TEXT in admin_client.get(URL).content.decode()
    response = admin_client.post(URL, STORED | {"password": SECRET}, follow=True)
    [message] = [str(m) for m in response.context["messages"] if CLEAR_TEXT in str(m)]
    assert SECRET not in message
    # Then as long as it is stored.
    content = admin_client.get(URL).content.decode()
    assert content.count(CLEAR_TEXT) == 2 and 'class="warning"' in content


def test_no_warning_without_a_password(admin_client):
    data = {"address": STORED["address"], "username": "", "password": ""}
    response = admin_client.post(URL, data, follow=True)
    assert not [m for m in response.context["messages"] if CLEAR_TEXT in str(m)]
    assert 'class="warning"' not in admin_client.get(URL).content.decode()


@pytest.mark.django_db
def test_without_settings_the_access_is_direct():
    assert outbound_proxy() is None


def test_unreadable_password_blocks(stored):
    """Without the right key, the proxy is not used without its password."""
    OutboundProxy.objects.update(encrypted_password=encrypt("x")[:-5])
    with pytest.raises(InternetError, match="password of the proxy"):
        outbound_proxy()
