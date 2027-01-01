"""State of the application itself. What is not known is never "good"."""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta

LONG_WAIT = timedelta(hours=3)
FUTURE = timedelta(hours=1)
GOOD, WARNING, BAD, UNKNOWN = "good", "warning", "bad", "unknown"
# The classes of the style sheet.
TONES = {GOOD: "supported", WARNING: "ending", BAD: "ended", UNKNOWN: "unknown"}
# After it, a version may have been published since.
CHECK_AGE = timedelta(days=3)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


@dataclass(frozen=True)
class Row:
    name: str
    level: str
    label: str
    succeeded_at: datetime | None = None
    failed_at: datetime | None = None
    details: tuple = ()
    page: str = ""
    is_partial: bool = False  # some of this data was not imported

    @property
    def tone(self):
        return TONES[self.level]


def data_level(succeeded_at, failed_at, is_old):
    """(level, label) of data that is imported."""
    if succeeded_at is None:
        return (BAD, "Failed") if failed_at else (UNKNOWN, "Never imported")
    if is_old:
        return BAD, "Too old"
    if failed_at and failed_at > succeeded_at:
        return WARNING, "Last import failed"
    return GOOD, "Up to date"


# For a supervision tool, which only reads these words.
OK, PROBLEM, NOT_KNOWN = "ok", "problem", "unknown"


def worst(checks):
    """What is not known is not "ok", and never hides a problem."""
    checks = set(checks) or {NOT_KNOWN}
    return next(one for one in (PROBLEM, NOT_KNOWN, OK) if one in checks)


def worker_check(row):
    return {GOOD: OK, UNKNOWN: NOT_KNOWN}.get(row.level, PROBLEM)


def import_check(row):
    """Did the last import of this data succeed, and completely?"""
    if row.failed_at and (row.succeeded_at is None or row.failed_at > row.succeeded_at):
        return PROBLEM
    if row.succeeded_at is None:
        return NOT_KNOWN
    return PROBLEM if row.is_partial or row.level == WARNING else OK


def age_check(row):
    if row.succeeded_at is None:
        return NOT_KNOWN
    return PROBLEM if row.level == BAD else OK  # "Too old": see data_level


def queue_level(is_alive, oldest, now):
    """(level, label). `oldest`: creation of the job that waits for the longest time."""
    if not is_alive:
        return (BAD, "Blocked") if oldest else (UNKNOWN, "Unknown")
    if oldest and now - oldest > LONG_WAIT:  # the worker answers, but the jobs do not advance
        return WARNING, "Waits for a long time"
    return GOOD, "Works"


def collection_level(succeeded_at, failed, late, servers, active):
    """(level, label). `failed` and `late`: how many of the `active` servers, not suspended."""
    if not servers:
        return UNKNOWN, "No server"
    if not active:  # nobody collects them: nothing says that they did not change
        return UNKNOWN, "Every server is suspended"
    if succeeded_at is None:
        return (BAD, "Failed") if failed else (UNKNOWN, "Never collected")
    if late or failed:
        return WARNING, "Not complete"
    return GOOD, "Up to date"


def backup_level(made_at, days, now, has_failed=False):
    """(level, label). `days`: 0 when the admin wants no warning. `has_failed`: since `made_at`."""
    if made_at is None:
        return (BAD, "Failed") if has_failed else (UNKNOWN, "Unknown")
    if not days or made_at > now + FUTURE:  # the clock was wrong
        return (WARNING, "Last backup failed") if has_failed else (UNKNOWN, "Age not checked")
    if now - made_at > timedelta(days=days):
        return BAD, "Too old"
    if has_failed:
        return WARNING, "Last backup failed"
    return GOOD, "Recorded"


def update_level(checked_at, failed_at, newer, now):
    """(level, label) of the installed version. An old or failed check says nothing: unknown."""
    if newer:
        return WARNING, "New version"
    # A date in the future: the clock was wrong.
    is_known = checked_at and -FUTURE <= now - checked_at <= CHECK_AGE
    if newer is None or not is_known or (failed_at and failed_at > checked_at):
        return UNKNOWN, "Unknown"
    return GOOD, "Up to date"


def backup_name(text):
    """The name of a file, without its folder. ValueError for anything else."""
    if not _NAME.fullmatch(text):
        raise ValueError("unexpected character")
    return text
