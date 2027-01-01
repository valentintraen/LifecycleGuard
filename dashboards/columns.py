"""How each list can be sorted: see config.sorting. In the keys, None means not known."""

from dataclasses import dataclass

from config.sorting import Column
from lifecycle.state import State
from matching.versions import order as version_order
from scores.rules import LABELS

from .advice import is_only_fixed
from .fleet import apart_of, levels_of


@dataclass
class Line:
    """What a row of a list has, whatever the list."""

    component: str = ""
    version: str = ""
    eol: object = None
    entries: list | None = None  # of the fleet, with their CVEs. None: nothing is known
    is_active: bool = True  # is the component still searched for?
    server: str = ""
    date: object = None
    servers: int = 0
    is_old: bool = False  # none of its servers was collected for 3 days


def end_of_life(line):
    """The date. A state that is not known has none, even if something was published."""
    eol = line.eol
    return None if eol is None or eol.state == State.UNKNOWN else eol.date


def urgency(line):
    """The numbers of open CVEs, the most urgent first: one P1 is before a hundred P4.

    Without any, it is only an answer when everything was checked, nothing is counted apart, and a
    server that has it is still collected.
    """
    if line.entries is None:
        return None
    levels = levels_of(line.entries)
    if levels.total():
        return tuple(levels[level] for level in LABELS)
    is_doubtful = any(entry.reasons or is_only_fixed(entry) for entry in line.entries)
    if is_doubtful or line.is_old or not line.is_active or apart_of(line.entries):
        return None
    return (0,) * len(LABELS)


SERVER = Column("Server", lambda line: line.server.lower())
COMPONENT = Column("Component", lambda line: line.component.lower())
VERSION = Column(
    "Version",
    lambda line: version_order(line.version),
    unknown="Their order is not known: they are not usual numbers of version, such as latest.",
    note="The versions of the same software stay together: 1.9 is before 1.10.",
    group=lambda line: line.component.lower(),
)
EOL = Column(
    "End of life", end_of_life, unknown="The state is unknown, or no date of end of life is known."
)
CVES = Column(
    "CVEs",
    urgency,
    unknown="No open CVE was found, but not everything was checked, some are counted apart, or "
    "nothing was collected for more than 3 days.",
    note="By the number of P1, then of P2, P3, not scored and P4.",
    is_descending=True,
)
SERVERS = Column("Servers", lambda line: line.servers, is_descending=True)


SOFTWARE = {
    "component": COMPONENT,
    "version": VERSION,
    "eol": EOL,
    "cves": CVES,
    "servers": SERVERS,
}
END_OF_LIFE = {"component": COMPONENT, "version": VERSION, "eol": EOL, "servers": SERVERS}
SERVER_SOFTWARE = {"component": COMPONENT, "version": VERSION, "eol": EOL, "cves": CVES}


def places(is_removed):
    """The CVEs of what is no longer installed are not counted: no order by their number."""
    return {
        "server": SERVER,
        "component": COMPONENT,
        "version": VERSION,
        "date": Column(
            "Removed" if is_removed else "Detected", lambda line: line.date, is_descending=True
        ),
        "eol": EOL,
        "cves": Column("CVEs", None) if is_removed else CVES,
    }


def _priority(row):
    order = [level for level in LABELS if level is not None]
    level = row.found.priority.level
    return None if level is None else -order.index(level)


CVE_LIST = {
    "priority": Column(
        "Priority",
        _priority,
        unknown="Neither EPSS nor CVSS is known: it can be serious.",
        is_descending=True,
    ),
    "severity": Column(
        "Severity",
        lambda row: row.found.priority.cvss,
        unknown="No CVSS score is known, or it could not be read.",
        is_descending=True,
    ),
    "first": Column(
        "First seen (UTC)",
        lambda row: row.first_at,
        unknown="The date is not known.",
        is_descending=True,
    ),
    "servers": Column("Servers", lambda row: len(row.servers), is_descending=True),
}
