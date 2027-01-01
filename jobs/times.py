"""Time of a run chosen in a time zone, and of a new attempt: pure functions.

The date is counted in the zone, then converted: a change of the clocks neither repeats nor skips a
daily run. A time that does not exist that day is moved after the change (02:30 becomes 03:30), and
one that exists twice is the first one.
"""

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, available_timezones


def zones():
    """Names of places, and UTC. The other ones are abbreviations and former names."""
    names = sorted(
        name
        for name in available_timezones()
        if "/" in name and not name.startswith(("Etc/", "SystemV/", "US/"))
    )
    return ["UTC", *names]


# Then once a day: never in a loop, and never given up in silence.
RETRIES = [timedelta(minutes=minutes) for minutes in (5, 15, 60, 360)]


def retry_delay(tries):
    """How long the worker waits after so many failures of the same thing."""
    return RETRIES[tries - 1] if tries <= len(RETRIES) else timedelta(days=1)


def at_time(day, at, zone):
    return datetime.combine(day, at, ZoneInfo(zone)).astimezone(UTC)


def first_run(now, at, zone):
    """The next time that the clocks of the zone show `at`."""
    day = now.astimezone(ZoneInfo(zone)).date()
    found = at_time(day, at, zone)
    return found if found > now else at_time(day + timedelta(days=1), at, zone)


def following_run(planned, now, days, at, zone):
    """The run after the one of `planned`, every `days` days. Those that were missed are dropped."""
    day = planned.astimezone(ZoneInfo(zone)).date()
    missed = max(0, (now.astimezone(ZoneInfo(zone)).date() - day).days)
    day += timedelta(days=missed // days * days)
    while (found := at_time(day, at, zone)) <= max(now, planned):
        day += timedelta(days=days)
    return found
