from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property

from collect.models import Installation
from exemptions.services import LABELS as RESULTS
from exemptions.services import UNIMPORTANT, numbers, numbers_of
from inventory.models import Server, in_service
from jobs.models import Job
from lifecycle import services as lifecycle
from matching.choices import cve_order
from matching.choices import waiting as products_waiting
from matching.verdict import is_vague
from nvd.services import waits_for_confirmation
from scores.rules import LABELS

from . import advice
from .advice import is_only_fixed
from .fleet import Fleet, apart_of, is_searched, levels_of, merged
from .rules import RECENT, STATES, severity

UNCHECKED = "unchecked"


# For the list of the servers: see inventory.search


def describe(servers):
    return Fleet(servers).servers


def select_servers(state, is_late, is_decommissioned=False):
    """Keys of the servers with this state."""
    found = Fleet(selection(None, is_decommissioned)).servers
    if state == "partly":
        found = {pk: row for pk, row in found.items() if row.has_unknown}
    elif state:
        found = {pk: row for pk, row in found.items() if row.state == STATES[state]}
    return [pk for pk, row in found.items() if row.is_late or not is_late]


# Versions


def installed_versions(component):
    """Suggested by the filter: with a component, its versions."""
    if component is None:
        return []
    rows = in_service(component.installations.filter(ended_at=None), "server__")
    rows = rows.order_by("version")
    return rows.values_list("version", flat=True).distinct()


def selection(tag, is_decommissioned=False):
    """Keys of the servers of a tag, or None for every one of those in service.

    `is_decommissioned`: only the decommissioned ones. They are never with the others.
    """
    if not tag and not is_decommissioned:
        return None
    servers = tag.servers.all() if tag else Server.objects.all()
    if is_decommissioned:
        servers = servers.exclude(decommissioned_at=None)
    else:
        servers = in_service(servers)
    return list(servers.values_list("pk", flat=True))


def servers_of(filters):
    """The selection of the filters of a page: see forms.FleetForm."""
    return selection(filters.get("tag"), bool(filters.get("decommissioned")))


def decommissioned_having(components):
    """The decommissioned servers where one of them is still installed: no list has them."""
    rows = Installation.objects.filter(ended_at=None, component__in=components)
    keys = rows.exclude(server__decommissioned_at=None).values("server")
    return list(Server.objects.filter(pk__in=keys))


def decommissioned_with(cve):
    """(servers, number): the decommissioned ones that have this CVE, open or marked, and how many
    others may have it: something was never compared, or never determined there."""
    if not (keys := selection(None, True)):
        return [], 0
    fleet = Fleet(keys)
    found = {server for item in advice.places(fleet, cve) for server in item.entry.servers}
    unsure = {
        server
        for entry in fleet.compared
        if entry.doubts or is_only_fixed(entry)
        for server in entry.servers
    }
    unsure |= {
        key
        for key, row in fleet.servers.items()
        if row.not_determined or not row.states or row.is_outdated
    }
    return list(Server.objects.filter(pk__in=found)), len(unsure - found)


def decommissioned_unsure(components):
    """The decommissioned servers where nobody knows if one of them is installed."""
    if not (keys := selection(None, True)):
        return []
    names = {component.name for component in components}
    rows = Fleet(keys, [component.pk for component in components]).servers.items()
    found = [
        key
        for key, row in rows
        if row.last_success is None or row.is_outdated or names & set(row.not_determined)
    ]
    return list(Server.objects.filter(pk__in=found))


def versions(found, filters):
    """Those that a filter selects."""
    if text := filters.get("q"):
        found = [row for row in found if text.lower() in row.component.name.lower()]
    if state := filters.get("state"):
        found = [row for row in found if row.eol.state == STATES[state]]
    if level := filters.get("cves"):
        found = [row for row in found if _has(row, level)]
    return found


def _has(version, level):
    if level == UNCHECKED:
        return bool(version.doubtful)
    wanted = None if level == "none" else int(level)
    found = [*version.found.values(), *version.apart.values()]
    return any(item.priority.level == wanted for item in found)


ASIDE = "without any sign of its presence, set aside, not verified"


def not_known(component, servers=None):
    """[(server, why)] where this component can be, and nothing says that it is not."""
    why = {}
    for pk, row in Fleet(servers).servers.items():
        if row.last_success is None:
            why[pk] = "never collected"
        elif component.name in row.undetermined:
            why[pk] = "could not be determined by the last collection"
        elif component.name in row.aside:
            why[pk] = ASIDE
        elif component.is_active and not is_searched(
            row.last_success, component.detection_changed_at
        ):
            why[pk] = "collected before the last change of the detection of this component"
    servers = Server.objects.filter(pk__in=why).order_by("name")
    return [(server, why[server.pk]) for server in servers]


# Changes

GONE, BY_HAND = "No longer installed", "Closed by an admin"  # see collect/closing.py


def _changes(now, period=RECENT, servers=None):
    since = now - period
    rows = Installation.objects.select_related("server", "component")
    if servers is not None:
        rows = rows.filter(server__in=servers)
    else:
        rows = in_service(rows, "server__")
    new = rows.filter(first_seen__gt=since).order_by("-first_seen", "-pk")
    return new, rows.filter(ended_at__gt=since).order_by("-ended_at", "-pk")


def count_changes(now):
    return sum(rows.count() for rows in _changes(now))


def changes(now, limit=None, period=RECENT, servers=None):
    """Installations seen for the first time, or gone, in this period. The last ones first."""
    new, gone = (rows[:limit] for rows in _changes(now, period, servers))
    found = [(row.first_seen, "Seen for the first time", row) for row in new]
    found += [(row.ended_at, BY_HAND if row.closing_reason else GONE, row) for row in gone]
    return sorted(found, key=lambda item: (item[0], item[2].pk), reverse=True)[:limit]


# CVEs


APART = "apart"  # value of the filter


@dataclass(eq=False)
class CveRow:
    """An open CVE, with everything that has it."""

    cve: str
    found: object  # one of them: the priority is that of the CVE
    is_new: bool = False  # found in the last 24 hours on a version, which can be older
    entries: list = field(default_factory=list)
    labels: set = field(default_factory=set)
    first_at: object = None  # when it was first found, on any version
    items: list = field(default_factory=list)  # Found, in the order of the entries
    apart: set = field(default_factory=set)  # servers whose kernel has it, counted apart

    @property
    def servers(self):
        return {server for entry in self.entries for server in entry.servers}

    @property
    def apart_servers(self):
        return self.apart - self.servers

    @property
    def results(self):
        """Its labels, always in the same order."""
        return [label for label in (*RESULTS.values(), UNIMPORTANT) if label in self.labels]

    @property
    def order(self):
        """The most urgent first, then those that are exploited, or the most likely to be.

        In each priority, what nothing published links to the installed version comes last.
        """
        priority = self.found.priority
        number = [-part for part in cve_order(self.cve)]
        is_safer = not self.found.is_exploited
        is_last = all(is_vague(item.row) for item in self.items)
        return (
            priority.order,
            is_safer,
            is_last,
            -(priority.epss or 0),
            -(priority.cvss or 0),
            number,
        )


def cves(fleet, filters=None):
    """[CveRow] that a filter selects. `fleet` is already limited to a component and a tag."""
    return sorted(_selected(fleet, filters or {}), key=lambda row: row.order)


def apart_like(fleet, filters):
    """How many CVEs counted apart have what these filters ask for."""
    return len(_selected(fleet, filters | {"counted": APART})) if fleet.apart else 0


def split(rows):
    """How many of these open CVEs are counted apart on other servers. Their line says it."""
    return sum(bool(row.apart_servers) for row in rows)


def split_like(fleet, filters):
    """The same, for the list of those counted apart: they are not in it."""
    if not any(entry.apart for entry in fleet.checked):
        return 0
    return split(_selected(fleet, filters | {"counted": ""}))


def _selected(fleet, filters):
    rows, since = {}, fleet.now - RECENT
    is_apart = filters.get("counted") == APART
    for entry in fleet.checked:
        for cve, item in (entry.apart if is_apart else entry.found).items():
            if is_apart and cve not in fleet.apart:
                continue
            row = rows.get(cve)
            if row is None:
                row = rows[cve] = CveRow(cve, item)
            row.entries.append(entry)
            row.items.append(item)
            row.labels.add(item.label)
            if item.is_exploited and item.is_unimportant:
                row.labels.add(UNIMPORTANT)
            row.is_new = row.is_new or item.row.opened_at > since
            row.first_at = min(row.first_at or item.row.opened_at, item.row.opened_at)
    if not is_apart:  # open on a server, and counted apart on another one: both are concerned
        for entry in fleet.checked:
            for cve in rows.keys() & (entry.apart or {}).keys():
                rows[cve].apart.update(entry.servers)
    found = rows.values()
    if text := filters.get("q"):
        found = [row for row in found if text.strip().upper() in row.cve]
    if level := filters.get("priority"):
        wanted = None if level == "none" else int(level)
        found = [row for row in found if row.found.priority.level == wanted]
    if name := filters.get("severity"):
        found = [row for row in found if severity(row.found.priority.cvss) == name]
    if filters.get("exploited"):
        found = [row for row in found if row.found.is_exploited]
    if filters.get("since"):
        found = [row for row in found if row.is_new]
    return found


def unimportant_unknown(fleet):
    """CVEs left out because a distribution considers them unimportant, without knowing if they are
    exploited: the NVD does not have them, or they could not be read."""
    left = merged(fleet.checked, "minor")
    return sum(item.is_exploited is None for item in left.values())


def exploited_unknown(fleet):
    """Open CVEs for which it is not known if they are exploited."""
    return sum(row.found.is_exploited is None for row in cves(fleet))


@dataclass
class Missing:
    """What a list of software cannot contain. `component`: the only one that it displays.

    Without any of these numbers, 0 is an answer. See templates/dashboards/missing.html.
    """

    component: object = None
    is_unknown: bool = False  # nothing was ever collected
    is_inactive: bool = False  # nobody looks for `component`
    old: int = 0  # servers not collected for a long time, or never
    outdated: int = 0  # collected before the last change of what they are asked for
    undetermined: int = 0  # servers whose last collection could not tell
    imprecise: int = 0  # versions left out by the filter, but perhaps the one asked for
    aside: object = None  # fleet.Aside: displayed apart

    def __bool__(self):
        numbers = self.old, self.outdated, self.undetermined, self.imprecise
        return self.is_unknown or self.is_inactive or any(numbers)


def never_collected():
    return not Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE).exists()


def missing(fleet, component=None):
    rows = fleet.servers.values()
    unknown = [set(row.undetermined) for row in rows]
    if component:
        unknown = [names & {component.name} for names in unknown]
    return Missing(
        component=component,
        # Without any server in the selection, nothing is wrong with the collections.
        is_unknown=all(row.last_success is None for row in rows)
        and (bool(rows) or never_collected()),
        is_inactive=bool(component) and not component.is_active,
        old=len(fleet.old_servers),
        outdated=sum(row.is_outdated for row in rows),
        undetermined=sum(map(bool, unknown)),
        imprecise=len(fleet.imprecise),
        aside=fleet.aside(component and [component.name]),
    )


@dataclass
class Gaps:
    """What a list of CVEs cannot contain. Without any gap, an empty list is an answer."""

    is_unchecked: bool = False
    is_empty: bool = False  # no version at all: nothing was compared
    is_only_fixed: bool = False
    missing: Missing = None

    def __bool__(self):
        # What is set aside is displayed apart, and does not put the whole list in doubt.
        return self.is_unchecked or self.is_empty or self.is_only_fixed or bool(self.missing)


def gaps(fleet, component=None):
    """`component`: the only one that the list displays."""
    return Gaps(
        is_unchecked=any(entry.reasons for entry in fleet.checked),
        is_empty=not fleet.compared,
        is_only_fixed=any(is_only_fixed(entry) for entry in fleet.compared),
        missing=missing(fleet, component),
    )


def levels(rows):
    """[(label, number, is urgent, value of the filter)]"""
    keys = {label: "none" if level is None else str(level) for level, label in LABELS.items()}
    return [(*item, keys[item[0]]) for item in numbers(row.found for row in rows)]


@dataclass
class ServerCves:
    """The CVEs of one server. An empty `found` is only an answer if `is_known`."""

    entries: list = field(default_factory=list)
    unchecked: int = 0  # versions
    is_known: bool = False
    aside: int = 0  # components not verified, that nothing suggests: always displayed
    is_only_fixed: bool = False

    # Only merged for the servers that are displayed.
    @cached_property
    def found(self):
        return merged(self.entries, "found")

    @cached_property
    def marked(self):
        return merged(self.entries, "marked")

    @cached_property
    def minor(self):
        return merged(self.entries, "minor")

    @cached_property
    def apart(self):
        return apart_of(self.entries)

    @cached_property
    def levels(self):
        """Counter of the open CVEs by level of priority: the numbers, without merging."""
        return levels_of(self.entries) if self.entries else Counter()

    @property
    def number(self):
        return sum(self.levels.values())


def server_cves(fleet):
    """{server: ServerCves} of every server, also those where nothing was found."""
    rows = {key: ServerCves() for key in fleet.servers}
    for entry in fleet.checked:
        for server in entry.servers:
            row = rows[server]
            row.unchecked += bool(entry.reasons)
            row.is_only_fixed |= is_only_fixed(entry)
            row.entries.append(entry)
    for key, state in fleet.servers.items():
        is_complete = key not in fleet.old_servers and not state.undetermined
        is_complete = is_complete and not state.is_outdated
        rows[key].aside = len(state.aside)
        rows[key].is_known = bool(is_complete and state.states and not rows[key].unchecked)
    return rows


def worst_servers(fleet, servers, cves, limit):
    """The servers that need attention first: their state, then their most urgent CVEs.

    `cves`: see `server_cves`."""
    order, rows = list(STATES.values()), []
    for key, state in fleet.servers.items():
        if key not in servers:
            continue
        levels = cves[key].levels
        urgency = [-levels[level] for level in LABELS]
        position = order.index(state.state), urgency, servers[key].name.lower()
        rows.append((position, {"server": servers[key], "row": state, "cves": cves[key]}))
    rows = [item for _, item in sorted(rows, key=lambda row: row[0])[:limit]]
    for item in rows:
        item["counts"] = numbers_of(item["cves"].levels)
    return rows


# What waits for a person (UX-4)


# Functions of other applications: more(user) returns the same rows as `waiting`.
WAITING = []
# And their warnings about the application itself: [(text, page)].
WARNINGS = []


def waiting(user):
    """[(text, number, page, query)] of what this user can validate."""
    found = [row for more in WAITING for row in more(user)]
    if user.is_admin and (keys := in_service(Server.objects).exclude(pending_host_key="").count()):
        found.append(("Host keys to approve", keys, "host_key_list", ""))
    if user.is_admin:
        if number := len(lifecycle.waiting()):
            text = "Components without a chosen product for their end-of-life dates"
            found.append((text, number, "eol_list", "?show=waiting"))
        # One step at a time: the products are useless before the first import.
        if not waits_for_confirmation(user) and (number := len(products_waiting())):
            text = "Components whose products are not certain for the CVEs"
            found.append((text, number, "nvdproduct_list", ""))
    return found
