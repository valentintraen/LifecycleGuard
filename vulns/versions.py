"""Order of the versions of Debian and RPM packages: pure functions.

Each function gives a key, so that versions compare like the keys: `deb_key(a) < deb_key(b)`.
"""

import re
from functools import lru_cache

_END = ((0,), 0)


def _split(version):
    """(epoch, version, revision). A missing revision is empty."""
    epoch, colon, rest = version.partition(":")
    if not colon:
        epoch, rest = "0", version
    if not re.fullmatch(r"\d{1,9}", epoch, re.ASCII) or not rest:
        raise ValueError("not a version")
    version, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch), version, revision


# Debian: deb-version(7)


def _deb_order(char):
    if char == "~":
        return -1  # before everything, even the end
    return ord(char) if char.isalpha() else ord(char) + 256


def _deb_part(text):
    parts = [
        (tuple(_deb_order(char) for char in other) + (0,), int(digits or 0))
        for other, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
        if other or digits
    ]
    # "" is "0". This zero is kept: "0~deb13u1" is lower than "0".
    return (*(parts or [_END]), _END)


@lru_cache(maxsize=2000)
def deb_key(version):
    if not re.fullmatch(r"[A-Za-z0-9.+~:-]{1,255}", version):
        raise ValueError("not a version")
    epoch, upstream, revision = _split(version)
    return epoch, _deb_part(upstream), _deb_part(revision)


# RPM: rpmvercmp


def _rpm_part(text):
    parts = []
    for item in re.findall(r"[~^]|[0-9]+|[A-Za-z]+", text):
        if item == "~":
            parts.append((-1,))  # before the end
        elif item == "^":
            parts.append((1,))  # after the end, before anything else
        elif item.isdigit():
            parts.append((3, int(item)))
        else:
            parts.append((2, item))
    return (*parts, (0,))


@lru_cache(maxsize=2000)
def rpm_key(version):
    if not re.fullmatch(r"[A-Za-z0-9._+~^:-]{1,255}", version):
        raise ValueError("not a version")
    epoch, upstream, release = _split(version)
    return epoch, _rpm_part(upstream), _rpm_part(release)
