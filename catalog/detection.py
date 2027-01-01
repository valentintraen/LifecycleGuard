"""Result of a detection. A failure is always UNKNOWN, never ABSENT."""

from dataclasses import dataclass
from enum import StrEnum


class State(StrEnum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


@dataclass(frozen=True, order=True)
class Found:
    name: str  # package, command, image or URL
    version: str  # as published by the project: 9.2p1
    full_version: str  # as known by the distribution: 1:9.2p1-2+deb12u3
    source: str = ""  # source package
    source_version: str = ""
    provider: str = ""  # see catalog/origins.py
    repository: str = ""


@dataclass(frozen=True)
class Detection:
    state: State
    found: tuple = ()
    reason: str = ""
    # When nothing shows that the software is there, why: "refused", "curl" or "mute". Any other
    # failure is a clue of its presence: something answered, or refused to.
    cause: str = ""
    has_clue: bool = False  # something of it was found, whatever the cause


def _is_usable(item):
    """The text comes from a server: it must fit in the database."""
    texts = (item.name, item.version, item.full_version, item.source)
    fits = len(item.name) <= 500 and all(len(text) <= 255 for text in texts[1:])
    is_printable = all(text.isprintable() for text in texts)
    return bool(fits and is_printable and item.version and item.full_version)


def present(*found):
    # A package whose installation was interrupted can have no version.
    if not all(_is_usable(item) for item in found):
        return unknown("A version is missing or not usable.")
    return Detection(State.PRESENT, tuple(sorted(set(found))))


def absent(reason=""):
    return Detection(State.ABSENT, reason=reason)


def unknown(reason, cause=""):
    return Detection(State.UNKNOWN, reason=reason, cause=cause)


def combine(states):
    """State of a component, from those of its detectors."""
    states = list(states)
    if State.PRESENT in states:
        return State.PRESENT
    if not states or State.UNKNOWN in states:
        return State.UNKNOWN
    return State.ABSENT
