"""Encryption of the secrets stored in the database."""

import base64
import binascii

from cryptography.fernet import Fernet, MultiFernet
from django.conf import settings

# Functions that return [(name, [encrypted values])] of what an application stores: they are checked
# by the command check_secrets.
STORED = []


def parse_keys(value):
    """Read a comma-separated list of keys: 32 random bytes each, in URL-safe base64.

    The first key encrypts; all of them decrypt. The message never contains a key.
    """
    keys = []
    for position, item in enumerate(value.split(","), start=1):
        key = item.strip().rstrip("=") + "="
        try:
            valid = len(base64.b64decode(key, altchars=b"-_", validate=True)) == 32
        except (binascii.Error, ValueError):
            valid = False
        if not valid:
            raise ValueError(f"key {position} is not 32 bytes in URL-safe base64")
        keys.append(key)
    return keys


def _fernet():
    return MultiFernet([Fernet(key) for key in settings.ENCRYPTION_KEYS])


def encrypt(text):
    return _fernet().encrypt(text.encode()).decode()


def decrypt(token):
    return _fernet().decrypt(token.encode()).decode()
