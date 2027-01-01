import re
from urllib.parse import urlsplit

_HOST = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?|[0-9a-f:.]*:[0-9a-f:.]*")


def parse_proxy_address(text):
    """Return `http://host:port`, always written the same way, or raise ValueError."""
    text = text.strip()
    if not text.isascii() or not text.isprintable():
        raise ValueError("unexpected character")
    parts = urlsplit(text)
    host = parts.hostname or ""
    is_plain = parts.path in ("", "/") and not (parts.query or parts.fragment or "@" in text)
    if parts.scheme != "http" or not parts.port or not is_plain or not _HOST.fullmatch(host):
        raise ValueError("not an address such as http://proxy.example.com:3128")
    return f"http://[{host}]:{parts.port}" if ":" in host else f"http://{host}:{parts.port}"
