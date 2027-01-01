"""Vulnerabilities of an installed package: pure functions. "Not checked" is never "no CVE"."""

import re
from dataclasses import dataclass
from datetime import timedelta

from .feeds import FIXED
from .versions import deb_key, rpm_key

_BRANCH = re.compile(r"\.el[0-9]+_([0-9]+)", re.ASCII)

# Add 1 when a change of the rules or of the order of versions can change a result: what was saved
# is then compared again when the worker starts, and is never displayed as "no CVE" in the meantime.
RULES = 2

WARNING_AGE = timedelta(days=7)
MAX_AGE = timedelta(days=30)

# Systems whose packages are compared, with the vendor written in their packages.
RPM_VENDORS = {
    "rhel": "Red Hat, Inc.",
    "rocky": "Rocky Enterprise Software Foundation",
    "almalinux": "AlmaLinux",
}
# Compared with the updates listed by dnf on an old system: some are missing from the archive.
PARTIAL = {"rocky"}
SOURCES = {"debian": "debian", "rhel": "redhat", "rocky": "rocky", "almalinux": "almalinux"}


def system_of(release):
    return release.partition(":")[0]


# What can be compared


@dataclass(frozen=True)
class Key:
    """A package of a release. Several servers share it."""

    release: str
    package: str
    version: str
    # RPM: some databases name the source package only, or list more CVEs for it.
    source: str = ""


def key_of(release, row):
    """Return (Key, "") or (None, reason). `row` is an installation."""
    system = system_of(release)
    if row.origin in ("docker", "http"):
        return None, "It does not come from the packages of the distribution."
    if not release:
        return None, "The release of the system is not known: collect again."
    if system not in SOURCES:
        return None, "The packages of this system are not compared yet."
    if row.origin == "command" and not row.source_package:
        return None, "It is not linked with certainty to a package of the distribution."
    if system == "debian":
        if row.provider != "distribution":
            return None, "It is not certain that this package comes from the distribution."
        name, source, version, key = row.source_package, "", row.source_version, deb_key
    else:
        if row.repository != RPM_VENDORS[system]:
            return None, "This package was not built by the distribution."
        is_kernel = row.origin == "command"
        name, version = row.name, row.full_version
        if is_kernel:
            name, version = "kernel-core", row.source_version
        source, key = row.source_package, rpm_key
        if ".module" in version:
            return None, "Packages of a module are not compared: its stream is not known."
    if not name or not version:
        return None, "The source package is not known: collect again."
    try:
        key(version)
    except ValueError:
        return None, "The version cannot be compared."
    return Key(release, name, version, source), ""


# Comparison


def merged(own, source):
    """Entries of a package and of its source."""
    if own is None or source is None:
        return None
    return own + [entry for entry in source if entry not in own]


def findings(key, entries):
    """{CVE: (kind, fixed version, is minor)} that concern this version."""
    order = deb_key if system_of(key.release) == "debian" else rpm_key
    own = order(key.version)
    found, updates = {}, {}
    for cve, kind, fixed, is_minor in entries:
        if kind == FIXED:
            updates.setdefault(cve, []).append((order(fixed), fixed, is_minor))
        else:
            found[cve] = (kind, fixed, is_minor)
    for cve, fixes in updates.items():
        if update := _missing_update(own, _branch(key.version), fixes):
            found[cve] = (FIXED, *update[1:])
    return found


def _branch(version):
    """Minor release a Red Hat package was built for: 3 in `1.0-2.el9_3.1`, "" when not written."""
    match = _BRANCH.search(version)
    return match[1] if match else ""


def _missing_update(own, branch, fixes):
    """The update to install, or None if the installed version has the fix.

    A CVE can be fixed in 9.2 by `1.0-1.el9_2.4`, then in 9.3 by `1.0-2.el9_3.1`. `1.0-2.el9_3` is
    higher than the first one without having the fix. An update for the same minor release decides.
    Without one, a version is only fixed when it is not lower than any update.
    """
    missing = sorted(fix for fix in fixes if own < fix[0])
    same = [fix for fix in missing if branch and _branch(fix[1]) == branch]
    if same or not missing:
        return same[0] if same else None
    if branch and any(_branch(fix[1]) == branch for fix in fixes):
        return None
    return missing[0]


def refusal(former, new, minimum):
    """Why a database cannot replace the former one, or "". `former` and `new`: {release: size}.

    A database cut in half is a failure of the site, not the end of half of the vulnerabilities.
    A release that disappears completely is no longer covered: its packages are not checked.
    """
    if sum(new.values()) < minimum:
        return "The database is almost empty."
    if 2 * sum(new.values()) < sum(former.values()):
        return "The database is much smaller than the previous one."
    for release, size in new.items():
        if 2 * size < former.get(release, 0):
            return "The database is much smaller than the previous one for one of the releases."
    return ""


# Display


@dataclass(frozen=True)
class Summary:
    is_checked: bool
    reason: str = ""
    fixed: int = 0
    unfixed: int = 0
    undetermined: int = 0
    minor: int = 0
    only_fixed: bool = False  # the source does not publish what has no fix
    is_partial: bool = False  # updates are known to be missing from the source
    is_old: bool = False
    dated_at: object = None
    is_nvd: bool = False  # see matching.services.Summary
    # Marked by a person as not concerned: not in the numbers above. See exemptions.
    marked: int = 0
    marked_exploited: int = 0
    unverified: int = 0
    is_unsure: bool = False  # an unimportant one is perhaps exploited: see exemptions

    @property
    def total(self):
        """With the marked ones: they are never displayed as "no known CVE"."""
        return self.fixed + self.unfixed + self.undetermined + self.minor + self.marked


def summary(counts, *, system, dated_at, now):
    """`counts`: {(kind, is minor): number} of the open findings."""
    age = now - dated_at
    numbers = {"fixed": 0, "open": 0, "undetermined": 0, "minor": 0}
    for (kind, is_minor), number in counts.items():
        numbers["minor" if is_minor else kind] += number
    if age > MAX_AGE and not any(numbers.values()):
        reason = f"The data is more than {MAX_AGE.days} days old."
        return Summary(False, reason, is_old=True, dated_at=dated_at)
    return Summary(
        True,
        fixed=numbers["fixed"],
        unfixed=numbers["open"],
        undetermined=numbers["undetermined"],
        minor=numbers["minor"],
        only_fixed=system != "debian",
        is_partial=system in PARTIAL,
        is_old=age > WARNING_AGE,
        dated_at=dated_at,
    )
