"""Business rules on servers: pure functions, without database access."""

import base64
import hashlib
import ipaddress
import re
from dataclasses import dataclass

DEFAULT_PORT = 22
NAME_LENGTH = 100
_LABEL = re.compile(r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?")


def is_valid_address(value):
    """Accept an IPv4 or IPv6 address, or a host name."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    labels = value.split(".")
    # A name ending in a number is a mistyped IPv4 address, such as 192.0.2.300.
    return (
        len(value) <= 253
        and all(_LABEL.fullmatch(label) for label in labels)
        and not labels[-1].isdigit()
    )


def fingerprint(host_key):
    """SHA-256 fingerprint of a "type base64" host key, as displayed by ssh-keygen."""
    if not host_key:
        return ""
    digest = hashlib.sha256(base64.b64decode(host_key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def host_key_file(host_key):
    """Usual path, on the server itself, of the public key to compare with."""
    kind = host_key.split()[0].removeprefix("ssh-") if host_key else ""
    kind = "ecdsa" if kind.startswith("ecdsa") else kind
    return f"/etc/ssh/ssh_host_{kind}_key.pub" if kind in ("ed25519", "ecdsa", "rsa") else ""


@dataclass(frozen=True)
class ServerLine:
    number: int
    name: str
    address: str
    port: int


def parse_server_lines(text):
    """Read one server per line: name, address and optional port.

    Fields are separated by a comma, a semicolon or a tab. Empty lines and lines starting with #
    are skipped. Return the valid lines and the errors.
    """
    lines, errors, seen = [], [], {}
    for number, raw in enumerate(text.splitlines(), start=1):
        if not raw.strip() or raw.strip().startswith("#"):
            continue
        fields = [field.strip() for field in re.split(r"[,;\t]", raw.strip())]
        if len(fields) not in (2, 3):
            errors.append(f"Line {number}: expected a name, an address and an optional port.")
            continue
        name, address = fields[:2]
        port = fields[2] if len(fields) == 3 and fields[2] else str(DEFAULT_PORT)
        problems = []
        if not name or len(name) > NAME_LENGTH or not name.isprintable():
            problems.append(f"the name must have 1 to {NAME_LENGTH} printable characters")
        if not is_valid_address(address):
            problems.append("the address is neither an IP address nor a host name")
        if not (re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535):
            problems.append("the port must be between 1 and 65535")
        if name.lower() in seen:
            problems.append(f"same name as line {seen[name.lower()]}")
        seen.setdefault(name.lower(), number)
        if problems:
            errors.append(f"Line {number}: {'; '.join(problems)}.")
        else:
            lines.append(ServerLine(number, name, address, int(port)))
    if not lines and not errors:
        errors.append("The list is empty.")
    return lines, errors


def summary(names, most=50):
    """Names on one line, for the audit log."""
    more = f" and {len(names) - most} more" if len(names) > most else ""
    return ", ".join(names[:most]) + more
