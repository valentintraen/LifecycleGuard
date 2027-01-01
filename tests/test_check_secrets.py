from io import StringIO

import pytest
from cryptography.fernet import Fernet
from django.core.management import CommandError, call_command

from config.crypto import encrypt
from config_store.models import OutboundProxy
from inventory.models import SSHProfile

pytestmark = pytest.mark.django_db
SECRET = "not-a-real-secret"


@pytest.fixture
def stored():
    SSHProfile.objects.create(name="web", username="app", encrypted_secret=encrypt(SECRET))
    OutboundProxy.objects.create(address="x", encrypted_password=encrypt(SECRET))


def check():
    out, err = StringIO(), StringIO()
    try:
        call_command("check_secrets", stdout=out, stderr=err)
    except CommandError as error:
        return False, out.getvalue() + err.getvalue() + str(error)
    return True, out.getvalue() + err.getvalue()


def test_right_key(stored):
    is_right, text = check()
    assert (
        is_right
        and "SSH profiles, proxy password and webhooks: 2, all readable" in text
        and SECRET not in text
    )


def test_another_key(stored, settings):
    settings.ENCRYPTION_KEYS = [Fernet.generate_key().decode()]
    is_right, text = check()
    assert not is_right and "SSH profile web" in text and "outbound proxy" in text


def test_damaged_passphrase(stored):
    SSHProfile.objects.update(encrypted_passphrase="damaged")
    assert not check()[0]


def test_nothing_stored():
    assert check()[0]


def test_a_profile_without_its_secret(stored):
    SSHProfile.objects.update(encrypted_secret="")
    is_right, text = check()
    assert not is_right and "SSH profile web: cannot be read" in text


def test_after_the_loss_of_the_key_the_list_is_not_an_error(stored, settings):
    """`restore.sh --lost-key` succeeded: it ends with what is left to do."""
    settings.ENCRYPTION_KEYS = [Fernet.generate_key().decode()]
    out, err = StringIO(), StringIO()
    call_command("check_secrets", "--lost-key", stdout=out, stderr=err)
    assert err.getvalue() == ""
    assert out.getvalue().splitlines() == [
        "To enter again in the application, because their key is lost:",
        "  SSH profile web",
        "  Password of the outbound proxy",
    ]


def test_with_the_right_key_nothing_has_to_be_entered_again(stored):
    out = StringIO()
    call_command("check_secrets", "--lost-key", stdout=out)
    assert "2, all readable" in out.getvalue()
