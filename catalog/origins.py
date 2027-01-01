"""Who provides an installed package: pure functions.

A distribution can maintain a version that its project has abandoned. Only a package that certainly
comes from the maintained part of the distribution is given to it: any doubt means "unknown".

The text is untrusted. Anything unexpected raises ValueError.
"""

import re
import shlex
from enum import StrEnum

from .packages import debian_upstream_version


class Provider(StrEnum):
    UNKNOWN = ""
    DISTRIBUTION = "distribution"
    OTHER = "other"


UNCERTAIN = (Provider.UNKNOWN, "")
MAX_NAME = 100

# APT. The field "maintainer" of a package is misleading: only its repository counts.

APT_SOURCES = "apt-cache policy"
_SYSTEMS = {"debian": "Debian", "ubuntu": "Ubuntu"}
# Extended support, backports: maintained by others, or longer than the system.
_RELATED = ("Debian", "Ubuntu", "Freexian")
_INSTALLED = "/var/lib/dpkg/status"

_FILE = re.compile(r" {1,10}-?\d+ (\S.*)")
_RELEASE = re.compile(r" +release (.*)")
_PACKAGE = re.compile(r"(\S+):")
_VERSION = re.compile(r"(?: \*\*\* | {5})(\S+) -?\d+(?: \(phased \d+%\))?")
_SOURCE = re.compile(r" {6,}-?\d+ (\S.*)")


def apt_command(names):
    """`names` are those of the detectors. They can contain * ? and [0-9], for dpkg only.

    Each one is a single argument, whatever it contains, and "--" ends the options. What dpkg prints
    goes to apt-cache through a pipe, one argument per line, and never through a shell.
    """
    query = shlex.join(["dpkg-query", "-W", "-f", r"${Package}\n", "--", *sorted(set(names))])
    # dpkg-query also complains about the names that are not installed.
    return rf"{query} 2>/dev/null | xargs -r -d '\n' apt-cache policy --"


def _apt_files(text):
    """{repository: its description}"""
    files, name = {}, None
    for line in text.splitlines():
        if match := _FILE.fullmatch(line):
            name = match[1]
        elif (match := _RELEASE.fullmatch(line)) and name:
            fields = (item.partition("=") for item in re.split(r",(?=[a-z]=)", match[1]))
            files[name] = {key: value for key, _, value in fields}
    return files


def _apt_provider(release, os_release):
    origin = release.get("o", "")
    codename = os_release.get("VERSION_CODENAME")
    suites = f"{release.get('a')} {release.get('n')}"
    system = _SYSTEMS.get(os_release.get("ID"))
    if (
        system
        and origin == system
        and codename
        and re.split(r"[-/]", release.get("n", ""))[0] == codename
        and release.get("c") == "main"  # Ubuntu does not maintain "universe" to the end
        and not re.search("backports|proposed", suites)
    ):
        return Provider.DISTRIBUTION
    if not system or not origin.strip() or origin.startswith(_RELATED):
        return Provider.UNKNOWN
    return Provider.OTHER


def _apt_tables(text):
    """[(package, installed version, {version: [repositories]})]"""
    tables, versions, sources = [], {}, []
    for line in text.splitlines():
        if match := _PACKAGE.fullmatch(line):
            versions = {}
            tables.append([match[1], None, versions])
        elif not tables:
            raise ValueError("unexpected line")
        elif line.startswith("  Installed: "):
            tables[-1][1] = line.removeprefix("  Installed: ")
        elif line.startswith(("  Candidate: ", "  Package pin: ")) or line == "  Version table:":
            continue
        elif match := _VERSION.fullmatch(line):
            sources = versions.setdefault(match[1], [])
        elif (match := _SOURCE.fullmatch(line)) and versions:
            if match[1] != _INSTALLED:
                sources.append(match[1])
        else:
            raise ValueError("unexpected line")
    return tables


def apt_providers(sources_text, tables_text, os_release):
    """{(package, full version): (provider, repository)}"""
    files = {
        name: (_apt_provider(release, os_release), release.get("o", ""))
        for name, release in _apt_files(sources_text).items()
    }
    providers = {}
    for package, installed, versions in _apt_tables(tables_text):
        if installed not in versions:
            continue
        origins = {
            version: {files.get(name, UNCERTAIN) for name in names}
            for version, names in versions.items()
        }
        own = origins.pop(installed)
        if not own:
            own = _superseded(installed, origins)
        providers[package, installed] = _choose(own)
    return providers


def _superseded(installed, origins):
    """An update is waiting, so the installed version is in no list any more."""
    found = set().union(*origins.values())
    if {kind for kind, _ in found} == {Provider.DISTRIBUTION}:
        upstream = {debian_upstream_version(version) for version in origins}
        # Another version could have been installed by hand.
        return found if debian_upstream_version(installed) in upstream else set()
    return found if {kind for kind, _ in found} == {Provider.OTHER} else set()


def _choose(origins):
    distribution = [origin for origin in origins if origin[0] == Provider.DISTRIBUTION]
    if distribution:
        return _usable(*min(distribution))
    if {kind for kind, _ in origins} == {Provider.OTHER}:
        return _usable(*min(origins))
    return UNCERTAIN


def _usable(provider, name):
    return (provider, name[:MAX_NAME]) if name.isprintable() else UNCERTAIN


# RPM. It knows the vendor of a package, not its repository. BaseOS, maintained to the end, looks
# like AppStream, which is not. dnf knows it, but writes a log on the server each time it is asked.

RPM_VENDORS = r"rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'"
_WHOLE_SYSTEM = {"fedora": "Fedora Project"}
_REBUILDS = (
    "Red Hat",
    "Rocky",
    "AlmaLinux",
    "CentOS",
    "Oracle",
    "Fedora",
    "Amazon",
    "CloudLinux",
    "(none)",
)


def rpm_providers(text, os_release):
    """{(package, version and release): (provider, vendor)}"""
    providers = {}
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != 3:
            raise ValueError("unexpected line")
        name, version, vendor = fields
        if vendor and _WHOLE_SYSTEM.get(os_release.get("ID")) == vendor:
            found = _usable(Provider.DISTRIBUTION, vendor)
        elif not vendor.strip() or vendor.startswith(_REBUILDS):
            # The repository is not certain, but the vendor is known.
            found = _usable(Provider.UNKNOWN, "" if vendor == "(none)" else vendor)
        else:
            found = _usable(Provider.OTHER, vendor)
        if providers.setdefault((name, version), found) != found:
            providers[name, version] = UNCERTAIN
    return providers


def rpm_key(package):
    """The epoch is not part of the list above."""
    return package.name, package.full_version.rpartition(":")[2]
