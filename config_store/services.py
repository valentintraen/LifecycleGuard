from urllib.parse import urlsplit

from cryptography.fernet import InvalidToken

from audit.changes import save_form
from config.crypto import decrypt

from .internet import InternetError, Proxy
from .models import OutboundProxy


def save_proxy(author, form):
    return save_form(author, form, extra=form.secret_changes)


def has_proxy():
    return OutboundProxy.objects.exclude(address="").exists()


def outbound_proxy():
    """The proxy to use, or None for a direct access. Raise InternetError if it is unusable."""
    stored = OutboundProxy.objects.first()
    if stored is None or not stored.address:
        return None
    try:
        password = decrypt(stored.encrypted_password) if stored.encrypted_password else ""
    except InvalidToken:
        raise InternetError("The password of the proxy cannot be read: enter it again.") from None
    parts = urlsplit(stored.address)
    return Proxy(parts.hostname, parts.port, stored.username, password)
