import secrets

import pytest
from cryptography.fernet import InvalidToken

from config.crypto import decrypt, encrypt, parse_keys


def new_key():
    return secrets.token_urlsafe(32)


@pytest.mark.parametrize("padding", ["", "="])
def test_key_padding_is_optional(padding):
    key = new_key()
    assert parse_keys(key + padding) == [key + "="]


@pytest.mark.parametrize("value", ["", "abc", "x" * 64, "é" * 43, "!" * 43])
def test_invalid_keys(value):
    with pytest.raises(ValueError, match="key 2"):
        parse_keys(f"{new_key()},{value}")


def test_round_trip_and_rotation(settings):
    old, new = new_key(), new_key()
    settings.ENCRYPTION_KEYS = parse_keys(old)
    token = encrypt("sécret")
    assert "sécret" not in token and token != encrypt("sécret")

    settings.ENCRYPTION_KEYS = parse_keys(f"{new},{old}")
    assert decrypt(token) == "sécret"
    settings.ENCRYPTION_KEYS = parse_keys(new)
    with pytest.raises(InvalidToken):
        decrypt(token)
