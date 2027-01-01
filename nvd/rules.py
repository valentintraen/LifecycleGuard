"""Which files of the NVD are needed, and when what is known is enough: pure functions."""

from datetime import timedelta

UPDATES = "modified"
FIRST_YEAR = 2002  # this file contains the older ones too
# `modified` holds the changes of the last 8 days. One day is kept as a margin.
MAX_GAP = timedelta(days=7)
# A yearly file is written at night, and not every night: `modified` completes it.
FULL_MARGIN = timedelta(days=2)
WARNING_AGE = timedelta(days=1)
# Free space needed where the worker runs, in bytes. The database is usually on the same disk.
FULL_SPACE = 3_000_000_000
UPDATE_SPACE = 500_000_000


def years(today):
    """Names of the yearly files. A new year needs no change of the code."""
    return [str(year) for year in range(FIRST_YEAR, today.year + 1)]


def is_optional(name, today):
    """The file of the new year is not published on the first of January."""
    return name == str(today.year) and today.month == 1


def missing(imported, today):
    """Yearly files without which nothing can be said to be absent."""
    return [name for name in years(today) if name not in imported and not is_optional(name, today)]


def has_gap(covered_until, published_at):
    """Changes older than what `modified` contains would be lost."""
    return covered_until is None or published_at - covered_until > MAX_GAP


def belongs_to(cve, name):
    """Protects from a file served in place of another one."""
    year = int(cve.split("-")[1])
    return name == UPDATES or year == int(name) or (int(name) == FIRST_YEAR and year < FIRST_YEAR)
