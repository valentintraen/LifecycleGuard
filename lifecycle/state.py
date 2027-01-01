"""State of a version: pure functions.

*Supported* needs a date in the future. It is never the answer to missing data.
"""

import datetime as dt
import re
from calendar import monthrange
from dataclasses import dataclass, replace
from enum import StrEnum

from .rules import address_of

SOON_MONTHS = 6
MAX_SUPPORTED_AGE = dt.timedelta(days=30)
EOAS, EOL, EOES = "eoas", "eol", "eoes"
DEFAULT_LABELS = {EOAS: "Active support", EOL: "Support", EOES: "Extended support"}


class State(StrEnum):
    ENDED = "End of life"
    ENDING = "Ending soon"
    SUPPORTED = "Supported"
    UNKNOWN = "Unknown"

    @property
    def tone(self):
        """Class of its color, always beside its name."""
        return self.name.lower()


@dataclass(frozen=True)
class Phase:
    """One of the supports of a cycle. `has_ended` was true or false at the publication."""

    label: str
    has_ended: bool | None
    date: dt.date | None


@dataclass(frozen=True)
class Source:
    product: str
    confirmed_at: dt.datetime  # imported, or entered by a person
    published_at: dt.datetime | None = None
    is_manual: bool = False
    author: str = ""
    origin: str = ""  # written by this person

    @property
    def origin_url(self):
        return address_of(self.origin)

    @property
    def dated_at(self):
        """The oldest one counts: a site can publish old data every day. None is not known."""
        if self.is_manual:
            return self.confirmed_at
        return self.published_at and min(self.published_at, self.confirmed_at)


@dataclass(frozen=True)
class Dates:
    source: Source
    phases: dict


@dataclass(frozen=True)
class EolState:
    state: State
    date: dt.date | None = None
    reason: str = ""
    support: str = ""  # name of the support that ends on this date
    source: Source | None = None
    note: str = ""
    follows: str = ""  # system followed by a package of the distribution
    # Of the project, even for a package of a distribution, which applies its own corrections.
    project: str = ""  # product of endoflife.date that has this cycle
    cycle: str = ""
    latest: str = ""  # last version published in this cycle
    latest_date: dt.date | None = None
    release_date: dt.date | None = None  # of the cycle
    latest_source: Source | None = None  # its age is not the one of the system
    is_borrowed: bool = False  # the product is not this software: only its dates are used


def unknown(reason, **fields):
    return EolState(State.UNKNOWN, reason=reason, **fields)


# Version and cycle


def segments(text):
    return re.findall(r"\d+|[a-z]+", text.lower().removeprefix("v"))


def cycle_of(version, cycles):
    """The most precise cycle: 3.11.2 is in 3.11, never in 3.1. None without a certain answer."""
    parts = segments(version)
    found = [
        (len(own), name) for name in cycles if (own := segments(name)) and parts[: len(own)] == own
    ]
    best = [name for size, name in found if size == max(found)[0]]
    return best[0] if len(best) == 1 else None


# What a publisher adds to a version: 8.4.21-22. Never .1, which is another version.
_REVISION = re.compile(r"[-+~_]\d[\w.+~-]*")
_EARLY = re.compile(r"(?<![a-z])(alpha|beta|dev|ea|pre|preview|rc)(?![a-z])")


def is_last(version, latest):
    """Is this version the last one of its cycle? None without a certain answer.

    8.4 does not say which one it is, a word can be the one of a version before the last one, and
    a version that is more recent than the published data proves that this data is old.
    """
    version, latest = version.lower().removeprefix("v"), latest.lower().removeprefix("v")
    if not version or not latest:
        return None
    if version.startswith(latest):
        rest = version[len(latest) :]
        is_revision = _REVISION.fullmatch(rest) and not _EARLY.search(rest)
        return True if not rest or is_revision else None
    for first, second in zip(segments(version), segments(latest), strict=False):
        if first != second:
            if first.isdigit() and second.isdigit() and int(first) < int(second):
                return False
            return None
    return None


# Dates


def add_months(day, months):
    year, month = divmod(day.year * 12 + day.month - 1 + months, 12)
    return dt.date(year, month + 1, min(day.day, monthrange(year, month + 1)[1]))


def evaluate(dates, basis, now):
    """State from the dates of one cycle, for the support chosen for the component."""
    source, today = dates.source, now.date()
    phase = dates.phases.get(basis)
    if phase is None:
        return unknown(f"No date is published for: {DEFAULT_LABELS[basis].lower()}.", source=source)
    label = phase.label or DEFAULT_LABELS[basis]
    fields = {"support": label, "source": source, "note": _note(dates, basis, today)}
    published = source.dated_at.date() if source.dated_at else None
    if phase.date is None:
        if phase.has_ended:
            return EolState(State.ENDED, reason="The exact date is not published.", **fields)
        if phase.has_ended is None or published is None:
            return unknown("No date is published for this version.", **fields)
        return unknown(
            f"Not ended on {published}, when the data was published: no date is known.", **fields
        )
    if _is_contradictory(phase, published):
        return unknown(f"The published data is contradictory about {phase.date}.", **fields)
    if phase.date <= today:
        return EolState(State.ENDED, phase.date, **fields)
    if phase.date <= add_months(today, SOON_MONTHS):
        return EolState(State.ENDING, phase.date, **fields)
    if not source.is_manual and (
        source.dated_at is None or now - source.dated_at > MAX_SUPPORTED_AGE
    ):
        reason = (
            f"The data is more than {MAX_SUPPORTED_AGE.days} days old. It announced {phase.date}."
        )
        return unknown(reason, **fields)
    return EolState(State.SUPPORTED, phase.date, **fields)


def _is_contradictory(phase, published):
    if phase.has_ended is None or published is None:
        return False
    return phase.date > published if phase.has_ended else phase.date < published


def _note(dates, basis, today):
    """The end of the standard support is never hidden by a later date, and conversely."""
    standard, main = dates.phases.get(EOAS), dates.phases.get(EOL)
    if basis != EOAS and standard:
        label = standard.label or DEFAULT_LABELS[EOAS]
        if standard.date and standard.date <= today:
            return f"{label} ended on {standard.date}."
        if standard.date is None and standard.has_ended:
            return f"{label} ended, on a date that is not published."
    if basis == EOAS and main and main.date:
        verb = "ended" if main.date <= today else "ends"
        return f"{main.label or DEFAULT_LABELS[EOL]} {verb} on {main.date}."
    return ""


# Packages of the distribution


def for_provider(provider, project, system, version):
    """State of a package, from the one of its project and the one of the system of the server.

    `system` is None when the system is not known. `version` is the version of the system.
    """
    if provider == "distribution":
        own = {
            "project": project.project,
            "cycle": project.cycle,
            "latest": project.latest,
            "latest_date": project.latest_date,
            "latest_source": project.latest_source,
            "release_date": project.release_date,
        }
        if system is None:
            return unknown(
                "This package follows its system, whose product is not known or not confirmed.",
                note=_project_note(project),
                **own,
            )
        follows = f"{system.source.product} {version}" if system.source else version
        note = " ".join(filter(None, (system.note, _project_note(project))))
        return replace(system, follows=follows, note=note, **own)
    is_manual = bool(project.source and project.source.is_manual)
    if provider != "other" and not is_manual and project.state == State.ENDED:
        ended = f" on {project.date}" if project.date else ""
        reason = f"The project ended{ended}, but another party may still maintain this software."
        return replace(project, state=State.UNKNOWN, date=None, reason=reason)
    return project


def _project_note(project):
    if not project.source or not project.date:
        return ""
    verb = "ended" if project.state == State.ENDED else "ends"
    origin = f"dates of {project.source.product}" if project.source.product else "entered date"
    return f"The project itself {verb} on {project.date} ({origin})."
