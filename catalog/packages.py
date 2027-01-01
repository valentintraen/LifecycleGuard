"""Installed packages: pure functions, from the text printed by the server to versions.

The text is untrusted. Anything unexpected raises ValueError, which means "unknown".
"""

import re
import shlex
from dataclasses import replace
from fnmatch import fnmatchcase

from .detection import Found

OS_RELEASE_COMMAND = "cat /etc/os-release"
_DPKG_FORMAT = (
    r"${Package}\t${db:Status-Abbrev}\t${Version}\t${source:Package}\t${source:Version}\n"
)
_RPM_FORMAT = r"%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{SOURCERPM}\n"
LIST_COMMANDS = {
    "dpkg": f"LC_ALL=C dpkg-query -W -f='{_DPKG_FORMAT}'",
    "rpm": f"LC_ALL=C rpm -qa --qf '{_RPM_FORMAT}'",
}
_FAMILIES = {"debian": "dpkg", "ubuntu": "dpkg", "rhel": "rpm", "fedora": "rpm", "centos": "rpm"}


def parse_os_release(text):
    values = {}
    for line in text.splitlines():
        name, equals, value = line.partition("=")
        if equals and name.isidentifier():
            try:
                values[name] = " ".join(shlex.split(value))
            except ValueError:
                continue
    return values


def package_manager(os_release):
    """Decide from the system, not from the tools: rpm can be installed on Debian."""
    names = [os_release.get("ID", ""), *os_release.get("ID_LIKE", "").split()]
    return next((_FAMILIES[name] for name in names if name in _FAMILIES), None)


_VERSIONED = {"rhel", "rocky", "almalinux"}


def release_of(os_release):
    """`debian:trixie` or `rocky:9`: the name of the release in the vulnerability databases.

    Empty when it is not certain. A derived system has its own name, never the one of its parent.
    """
    system = os_release.get("ID", "")
    if system in _VERSIONED:
        release = os_release.get("VERSION_ID", "").partition(".")[0]
    else:
        release = os_release.get("VERSION_CODENAME", "")
    is_valid = re.fullmatch(r"[a-z0-9_-]{1,30}:[a-z0-9]{1,30}", f"{system}:{release}", re.ASCII)
    return f"{system}:{release}" if is_valid else ""


def debian_upstream_version(full_version):
    """`1:9.2p1-2+deb12u3` is version `9.2p1` of the project."""
    version = full_version.partition(":")[2] or full_version  # epoch
    version = version.rpartition("-")[0] or version  # Debian revision
    version = version.rpartition("+really")[2]  # 2.0+really1.9 is 1.9
    # Repackaged sources, and updates of packages without a Debian revision.
    return re.sub(r"[+~.](dfsg|ds|repack|deb\d|ubuntu\d|bpo\d).*$", "", version) or version


# Checked in the packages of Debian and Ubuntu: their names are used by another software. It is
# installed all the same, so it is never told as absent: see `is_other`.
_OTHERS = {
    "loki": re.compile(r"2\.4\.7\.4(-|$)"),  # an analysis of genes, not the one of Grafana
    "pdftk": re.compile(r"2\.02-5"),  # empty: it only installs pdftk-java
}


def is_other(package):
    """Its version says nothing of the software that is known under the name of this package."""
    return package.name in _OTHERS and _OTHERS[package.name].match(package.full_version) is not None


# In Ubuntu 22.04, these packages have the number of the SDK of the same day: 7.0.119 contains the
# runtime 7.0.19. The next versions of .NET, and the other systems, give the number of the runtime.
_DOTNET = re.compile(r"(dotnet-(runtime|hostfxr|host)|aspnetcore-runtime)-\d")


def _dpkg_version(name, full_version):
    version = debian_upstream_version(full_version)
    sdk = re.fullmatch(r"(\d+\.\d+\.)1(\d\d)", version, re.ASCII)
    if sdk and _DOTNET.match(name):
        return f"{sdk[1]}{int(sdk[2])}"
    return version


def parse_dpkg(text):
    packages = set()
    for name, status, version, source, source_version in _rows(text, 5):
        # Second letter of the status: n is not installed, c only has configuration files left.
        if len(status) < 2 or status[1] not in "ncHUFWti":
            raise ValueError("unexpected package status")
        if status[1] not in "nc":
            packages.add(Found(name, _dpkg_version(name, version), version, source, source_version))
    return _not_empty(packages)


def parse_rpm(text):
    packages = set()
    for name, epoch, version, release, source_rpm in _rows(text, 5):
        if name == "gpg-pubkey":  # a signing key, listed like a package
            continue
        prefix = "" if epoch in ("(none)", "0") else f"{epoch}:"
        # openssl-3.0.7-1.el9.src.rpm
        source = source_rpm.rsplit("-", 2)[0] if source_rpm.count("-") >= 2 else name
        packages.add(Found(name, version, f"{prefix}{version}-{release}", source))
    # There, `perl-base` is the module `base`, with its own version: 2.27 for Perl 5.32.1. It needs
    # `perl-libs`, which has the version of Perl: see `matching`.
    has_libs = any(package.name == "perl-libs" for package in packages)
    for package in [package for package in packages if package.name == "perl-base"]:
        packages.remove(package)
        if not has_libs:
            packages.add(replace(package, version=""))  # not determined
    return _not_empty(packages)


def _rows(text, size):
    for line in text.splitlines():
        fields = line.split("\t")
        if len(fields) != size or not fields[0] or not line.replace("\t", "").isprintable():
            raise ValueError("unexpected package line")
        # An incomplete installation can have no version.
        yield fields


def _not_empty(packages):
    if not packages:
        raise ValueError("no package at all")
    return sorted(packages)


PARSERS = {"dpkg": parse_dpkg, "rpm": parse_rpm}


def matching(packages, pattern):
    """`pattern` is a package name, where * ? and [0-9] have the same meaning as in a shell."""
    found = [package for package in packages if fnmatchcase(package.name, pattern)]
    if not found and fnmatchcase("perl-base", pattern):  # on Red Hat systems only
        return [package for package in packages if package.name == "perl-libs"]
    return found
