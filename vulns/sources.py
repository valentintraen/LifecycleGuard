"""Where the vulnerability databases are downloaded from.

Each file is complete and the same for every installation: nothing tells which systems, packages or
versions are used here. Asking an API about a package would tell it.
"""

from dataclasses import dataclass

from .feeds import parse_debian, parse_osv

_OSV = "osv-vulnerabilities.storage.googleapis.com"
MB = 1_000_000


@dataclass(frozen=True)
class Database:
    key: str
    label: str
    publisher: str
    host: str
    path: str
    max_bytes: int
    parse: object
    max_unpacked: int | None = None


DATABASES = (
    Database(
        "debian",
        "Debian",
        "Debian security tracker",
        "security-tracker.debian.org",
        "/tracker/data/json",
        60 * MB,
        parse_debian,
        max_unpacked=300 * MB,
    ),
    Database(
        "redhat",
        "Red Hat Enterprise Linux",
        "Red Hat (CC BY 4.0), OSV",
        _OSV,
        "/Red%20Hat/all.zip",
        120 * MB,
        lambda body: parse_osv("rhel", body),
    ),
    Database(
        "rocky",
        "Rocky Linux",
        "Rocky Linux, OSV",
        _OSV,
        "/Rocky%20Linux/all.zip",
        60 * MB,
        lambda body: parse_osv("rocky", body),
    ),
    Database(
        "almalinux",
        "AlmaLinux",
        "AlmaLinux, OSV",
        _OSV,
        "/AlmaLinux/all.zip",
        60 * MB,
        lambda body: parse_osv("almalinux", body),
    ),
)
