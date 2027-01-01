"""Read the vulnerability databases of the distributions: pure functions.

The text is untrusted. A wrong envelope refuses everything. A package that cannot be read is kept
without entries (None): it is not checked, and never said to have no CVE.
"""

import json
import re
from dataclasses import dataclass, field

from .archive import ArchiveError, Limits, read_entries
from .versions import deb_key, rpm_key

FIXED, OPEN, UNDETERMINED = "fixed", "open", "undetermined"
KINDS = {FIXED, OPEN, UNDETERMINED}
MAX_PACKAGES = 50_000
# More than that is a change of format.
MAX_UNREADABLE = 0.05
_CVE = re.compile(r"CVE-\d{4}-\d{4,10}", re.ASCII)
_PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,199}", re.ASCII)
_RELEASE = re.compile(r"[a-z]{2,30}", re.ASCII)


class FeedError(ValueError):
    """Nothing can be used. The message can be displayed."""


@dataclass
class Database:
    """{release: {package: entries}}. An entry is [CVE, kind, fixed version, is minor].

    A CVE has one entry for each update that fixes it: often one per minor release.
    """

    releases: dict = field(default_factory=dict)

    def counts(self):
        return {
            release: sum(len(entries or ()) for entries in packages.values())
            for release, packages in self.releases.items()
        }


def _check(database):
    packages = [entries for found in database.releases.values() for entries in found.values()]
    if not packages:
        raise FeedError("The database is empty.")
    if sum(entries is None for entries in packages) > MAX_UNREADABLE * len(packages):
        raise FeedError("The database does not have the expected format.")
    return database


# Debian security tracker: {package: {CVE: {"releases": {release: {"status": …}}}}}


def parse_debian(body):
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        raise FeedError("The answer is not valid JSON.") from None
    if not isinstance(data, dict) or not 0 < len(data) <= MAX_PACKAGES:
        raise FeedError("The answer does not have the expected format.")
    database = Database()
    for package, vulnerabilities in data.items():
        if not _PACKAGE.fullmatch(package) or not isinstance(vulnerabilities, dict):
            raise FeedError("The answer does not have the expected format.")
        for name, vulnerability in vulnerabilities.items():
            # Problems without a CVE number yet have a temporary name.
            if name.startswith("TEMP-"):
                continue
            releases = vulnerability.get("releases") if isinstance(vulnerability, dict) else None
            if not _CVE.fullmatch(name) or not isinstance(releases, dict):
                raise FeedError("The answer does not have the expected format.")
            for release, status in releases.items():
                if not _RELEASE.fullmatch(release):
                    raise FeedError("The answer does not have the expected format.")
                found = database.releases.setdefault(f"debian:{release}", {})
                entries = found.setdefault(package, [])
                if entries is None:
                    continue
                try:
                    entry = _debian_entry(name, status)
                except ValueError:
                    found[package] = None
                    continue
                if entry:
                    entries.append(entry)
    return _check(database)


def _debian_entry(name, status):
    """None when this release was never affected."""
    if not isinstance(status, dict):
        raise ValueError("unexpected status")
    is_minor = status.get("urgency") == "unimportant"
    match status.get("status"):
        case "resolved":
            fixed = status.get("fixed_version")
            if not isinstance(fixed, str):
                raise ValueError("no fixed version")
            if fixed == "0":
                return None
            deb_key(fixed)
            return [name, FIXED, fixed, is_minor]
        case "open":
            return [name, OPEN, "", is_minor]
        case "undetermined":
            return [name, UNDETERMINED, "", is_minor]
    raise ValueError("unexpected status")


# OSV: one JSON file per advisory. These sources only publish what is fixed.

LIMITS = Limits(entries=100_000, entry_bytes=20_000_000, total_bytes=1_500_000_000)
ECOSYSTEMS = {
    # The other ones are extended updates, or products added to the system.
    "rhel": r"Red Hat:enterprise_linux:(\d{1,2})(?:\.\d{1,2})?"
    r"(?:::(?:baseos|appstream|crb|server|client|workstation|computenode))?",
    "rocky": r"Rocky Linux:(\d{1,2})",
    "almalinux": r"AlmaLinux:(\d{1,2})",
}


def parse_osv(system, body, limits=LIMITS):
    ecosystem = re.compile(ECOSYSTEMS[system], re.ASCII)
    found = {}  # {release: {package: {CVE: fixed versions}, or None}}
    try:
        for content in read_entries(body, limits):
            _read_advisory(content, system, ecosystem, found)
    except ArchiveError as error:
        raise FeedError(str(error)) from None
    return _check(
        Database(
            {
                release: {
                    package: None
                    if fixes is None
                    else [
                        [cve, FIXED, fixed, False]
                        for cve in sorted(fixes)
                        for fixed in sorted(fixes[cve], key=rpm_key)
                    ]
                    for package, fixes in packages.items()
                }
                for release, packages in found.items()
            }
        )
    )


def _read_advisory(content, system, ecosystem, found):
    try:
        advisory = json.loads(content)
    except (ValueError, RecursionError):
        raise FeedError("An entry of the archive is not valid JSON.") from None
    if not isinstance(advisory, dict) or not isinstance(advisory.get("affected", []), list):
        raise FeedError("An entry of the archive does not have the expected format.")
    if advisory.get("withdrawn"):
        return
    names = set()
    for key in ("upstream", "aliases", "related"):
        values = advisory.get(key) or []
        if not isinstance(values, list):
            raise FeedError("An entry of the archive does not have the expected format.")
        names |= {name for name in values if isinstance(name, str) and _CVE.fullmatch(name)}
    for affected in advisory.get("affected", []):
        package = affected.get("package") if isinstance(affected, dict) else None
        if not isinstance(package, dict):
            raise FeedError("An entry of the archive does not have the expected format.")
        match = ecosystem.fullmatch(str(package.get("ecosystem")))
        name = package.get("name")
        if not match:
            continue
        if not isinstance(name, str) or not _PACKAGE.fullmatch(name):
            raise FeedError("An entry of the archive does not have the expected format.")
        packages = found.setdefault(f"{system}:{match[1]}", {})
        fixes = packages.setdefault(name, {})
        if fixes is None or not names:
            continue
        try:
            fixed = _fixed_version(affected)
        except ValueError:
            packages[name] = None
            continue
        # Several streams of a module have the same package names: they cannot be compared.
        if ".module" in fixed:
            continue
        for cve in names:
            fixes.setdefault(cve, set()).add(fixed)


def _fixed_version(affected):
    ranges = affected.get("ranges")
    if not isinstance(ranges, list) or len(ranges) != 1 or affected.get("versions"):
        raise ValueError("unexpected range")
    if not isinstance(ranges[0], dict) or not isinstance(ranges[0].get("events"), list):
        raise ValueError("unexpected range")
    match ranges[0]["events"]:
        case [{"introduced": "0"}, {"fixed": str(fixed)}]:
            rpm_key(fixed)
            return fixed
    raise ValueError("unexpected range")
