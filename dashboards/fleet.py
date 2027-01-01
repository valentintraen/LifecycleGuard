"""State of every server, version and CVE, for any list and any number (DSH-1 to DSH-7).

The numbers of the home page and the lists come from here: they cannot be different. Thousands of
servers have the same versions, so each different installation is only evaluated once.
"""

from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property
from typing import NamedTuple

from django.contrib.postgres.aggregates import ArrayAgg
from django.db.models import Max, Q
from django.utils import timezone

from catalog.models import Component
from collect.models import Installation
from exemptions import services as exemptions
from exemptions.rules import target_of
from inventory.models import Server, ServerTag, in_service
from jobs.models import Job
from lifecycle import services as lifecycle
from lifecycle.state import State
from matching import services as matching
from matching.versions import rank
from vulns import services as vulns

from .rules import (
    INACTIVE,
    UNIMPORTANT_UNKNOWN,
    doubts,
    is_late,
    is_old,
    is_version,
    may_be_version,
    server_state,
)

# Everything that the rules read. Two installations with the same values have the same answers.
FIELDS = ["component_id", "origin", "name", "version", "full_version"]
FIELDS += ["source_package", "source_version", "provider", "repository"]


@dataclass(eq=False)
class Entry:
    """An installation, seen on one or more servers with the same release."""

    release: str
    row: Installation
    servers: list
    cves: object = None  # result of the comparison
    # None until `Fleet.compared` or `Fleet.checked` is read: a page that forgets it fails, and
    # never displays that nothing was found.
    doubts: list | None = None  # why the comparison cannot be complete
    unsure: list | None = None  # what else is not known about its CVEs, once they are read
    found: dict | None = None  # {CVE: Found}: open, and not marked
    marked: dict | None = None
    minor: dict | None = None
    apart: dict | None = None  # of a kernel without a known package: see exemptions.rules.is_apart

    @property
    def reasons(self):
        """Why "0 CVE" would not be an answer. It fails before `Fleet.checked` is read.

        `doubts` alone says if a CVE that is not found is fixed: see notify.watch.
        """
        return self.doubts + self.unsure

    @property
    def priorities(self):
        return exemptions.numbers(self.found.values())

    @cached_property
    def levels(self):
        """Counter of its open CVEs by level of priority."""
        return Counter(item.priority.level for item in self.found.values())

    @property
    def exploited(self):
        return sum(bool(item.is_exploited) for item in self.found.values())

    @property
    def marked_exploited(self):
        return sum(bool(item.is_exploited) for item in self.marked.values())

    @property
    def is_unchecked(self):
        return not self.cves.is_checked

    @property
    def is_compared(self):
        """Nothing was found, in only a part of the data. Never with the data of a distribution."""
        return getattr(self.cves, "is_compared", False)


def merged(entries, name):
    """{CVE: Found} of several entries. `name`: found, marked, minor or apart."""
    return {cve: item for entry in entries for cve, item in getattr(entry, name).items()}


def apart_of(entries):
    """Those counted apart. One that is open in another entry is already in the numbers."""
    if not any(entry.apart for entry in entries):
        return {}
    found = set().union(*(entry.found for entry in entries))
    return {cve: item for cve, item in merged(entries, "apart").items() if cve not in found}


def has_apart(entries):
    """Is `apart_of` not empty? Without merging: it is asked for every server."""
    return any(
        cve not in found
        for entry in entries
        if entry.apart
        for found in [set().union(*(other.found for other in entries))]
        for cve in entry.apart
    )


def levels_of(entries):
    """The same Counter for several entries, where a CVE counts once.

    A kernel can have 20,000 CVEs on 1,000 servers: they are counted once for all, and only those
    of the other entries are compared with them. The priority of a CVE is the same everywhere.
    """
    largest, *others = sorted(entries, key=lambda entry: len(entry.found), reverse=True)
    levels, seen = largest.levels.copy(), set()
    for entry in others:
        for cve, item in entry.found.items():
            if cve not in largest.found and cve not in seen:
                seen.add(cve)
                levels[item.priority.level] += 1
    return levels


@dataclass(eq=False)
class Version:
    """A version of a component, with one answer about its end of life."""

    component: Component
    version: str
    eol: object
    entries: dict = field(default_factory=dict)  # {Entry: servers}
    old_servers: set = field(default_factory=set)  # not collected for a long time

    @property
    def servers(self):
        return {server for servers in self.entries.values() for server in servers}

    @property
    def doubtful(self):
        """Servers where its CVEs are not known, or not completely."""
        return {
            server
            for entry, servers in self.entries.items()
            if len(entry.reasons)  # fails when `checked` was not read
            for server in servers
        }

    @property
    def doubtful_among(self):
        """Their number, when it is not every server of the version."""
        return len(self.doubtful) if self.doubtful != self.servers else 0

    @property
    def is_unchecked(self):
        """Nothing at all is known, wherever there is a doubt. False without any doubt."""
        doubtful = [entry for entry in self.entries if entry.reasons]
        return bool(doubtful) and not any(entry.cves.is_checked for entry in doubtful)

    @property
    def is_compared(self):
        """A part at least was compared, wherever `is_unchecked` is true."""
        return any(entry.is_compared for entry in self.entries)

    @property
    def reasons(self):
        return sorted({text for entry in self.entries for text in entry.reasons})

    @property
    def only_fixed(self):
        return any(getattr(entry.cves, "only_fixed", False) for entry in self.entries)

    @property
    def found(self):
        return self._all("found")

    @property
    def marked(self):
        return self._all("marked")

    @property
    def minor(self):
        return self._all("minor")

    @cached_property
    def apart(self):
        return apart_of(self.entries)

    @property
    def exploited(self):
        return sum(bool(item.is_exploited) for item in self.found.values())

    @property
    def marked_exploited(self):
        return sum(bool(item.is_exploited) for item in self.marked.values())

    @property
    def priorities(self):
        return exemptions.numbers(self.found.values())

    def _all(self, name):
        return merged(self.entries, name)


@dataclass(eq=False)
class ServerRow:
    """What the pages say about a server."""

    is_late: bool
    last_success: object
    is_old: bool = False  # the same, also when nobody expects a collection
    undetermined: list = field(default_factory=list)  # the last collection could not tell
    states: Counter = field(default_factory=Counter)
    # Not determined either, but nothing suggests that they are there: they do not change the state.
    aside: list = field(default_factory=list)
    # Collected before the last change of the detection: something was perhaps not looked for.
    is_outdated: bool = False

    @property
    def not_determined(self):
        """All of them: what is set aside is never known to be absent."""
        return [*self.undetermined, *self.aside]

    @property
    def state(self):
        return server_state(self.states, self.last_success is not None, bool(self.undetermined))

    @property
    def unknown(self):
        """Versions whose state is not known: counted apart, whatever the state of the server."""
        return self.states[State.UNKNOWN]

    @property
    def has_unknown(self):
        return bool(self.unknown) or self.state == State.UNKNOWN


def last_change_of_the_detection(components=None):
    """Of these components, or of the whole catalog: a server collected before was not asked."""
    active = Component.objects.filter(is_active=True)
    if components is not None:
        active = active.filter(pk__in=components)
    return active.aggregate(at=Max("detection_changed_at"))["at"]


def is_searched(last_success, changed_at):
    """Did the last collection look for what the catalog has since `changed_at`?"""
    return last_success is not None and (changed_at is None or last_success >= changed_at)


class Aside(NamedTuple):
    components: int
    servers: int


class Fleet:
    """`servers` and `components` limit what is read. None: all of them, but the decommissioned
    servers, that are only read when their keys are given (INV-10).

    `version`: only the versions that it selects, see rules.is_version.
    """

    def __init__(self, servers=None, components=None, version=""):
        self.now = timezone.now()
        self.server_keys, self.component_keys = servers, components
        self.version = version

    @cached_property
    def entries(self):
        rows = Installation.objects.filter(ended_at=None).order_by()
        if self.server_keys is not None:
            rows = rows.filter(server__in=self.server_keys)
        else:
            rows = in_service(rows, "server__")
        if self.component_keys is not None:
            # The state of a package of the distribution is that of the system.
            systems = Q(component__in=lifecycle.system_components())
            rows = rows.filter(systems | Q(component__in=self.component_keys))
        groups = list(rows.values("server__release", *FIELDS).annotate(servers=ArrayAgg("server")))
        limited = exemptions.tags_in_marks({group["component_id"] for group in groups})
        links = ServerTag.objects.filter(tag__in=set().union(*limited.values()))
        tags = {}
        for server, tag in links.values_list("server", "tag") if limited else ():
            tags.setdefault(server, set()).add(tag)
        found = []
        for group in groups:
            release, servers = group.pop("server__release"), group.pop("servers")
            # A mark can concern only some of these servers: they are then apart.
            parts, used = {}, limited.get(group["component_id"], set())
            for server in servers:
                parts.setdefault(frozenset(tags.get(server, set()) & used), []).append(server)
            for own_tags, own in parts.items():
                row = Installation(**group)
                row.mark_tags = own_tags
                found.append(Entry(release, row, own))
        return found

    @cached_property
    def components(self):
        return Component.objects.in_bulk({entry.row.component_id for entry in self.entries})

    def _is_asked(self, entry):
        if self.version and not is_version(entry.row.version, self.version):
            return False
        return self._is_chosen(entry)

    def _is_chosen(self, entry):
        key = entry.row.component_id
        if key not in self.components:  # deleted since the installations were read
            return False
        return self.component_keys is None or key in self.component_keys

    @cached_property
    def imprecise(self):
        """Versions that the filter leaves out, but that are perhaps the one asked for."""
        if not self.version:
            return set()
        return {
            (entry.row.component_id, entry.row.version)
            for entry in self.entries
            if may_be_version(entry.row.version, self.version) and self._is_chosen(entry)
        }

    @cached_property
    def places(self):
        """[(server, Entry, EolState)]"""
        context = lifecycle.Context({entry.row.component_id for entry in self.entries})
        by_server, cache, places = {}, {}, []
        for entry in self.entries:
            for server in entry.servers:
                by_server.setdefault(server, []).append(entry)
        for server, entries in by_server.items():
            system = context.system_of([entry.row for entry in entries])
            for entry in filter(self._is_asked, entries):
                key = entry, system
                if key not in cache:
                    cache[key] = context.state(entry.row, system)
                places.append((server, entry, cache[key]))
        return places

    @cached_property
    def servers(self):
        """{server key: ServerRow}, also for those where nothing was found."""
        jobs = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE).order_by()
        servers = Server.objects.order_by()
        if self.server_keys is None:
            servers = in_service(servers)
        else:
            servers, jobs = (
                servers.filter(pk__in=self.server_keys),
                jobs.filter(server__in=self.server_keys),
            )
        last = jobs.order_by("server", "-pk").distinct("server")
        last = list(last.values_list("server", "started_at", "unknown"))
        # The name can have changed since the collection.
        keys = {item["key"] for _, _, unknown in last for item in unknown if "key" in item}
        names = Component.objects.filter(pk__in=keys).values_list("pk", "name")
        names = dict(names) if keys else {}
        done = {pk: (date, unknown) for pk, date, unknown in last}
        changed_at = last_change_of_the_detection(self.component_keys)
        rows = {}
        # Nobody expects a collection from the others.
        waits = Q(is_suspended=False, decommissioned_at=None)
        for pk, is_expected in servers.annotate(waits=waits).values_list("pk", "waits"):
            date, unknown = done.get(pk, (None, []))
            rows[pk] = row = ServerRow(
                is_late(date, not is_expected, self.now), date, is_old(date, self.now)
            )
            row.is_outdated = date is not None and not is_searched(date, changed_at)
            for item in unknown:
                own = row.aside if item.get("aside") else row.undetermined
                own.append(names.get(item.get("key"), item["component"]))
        for server, _, eol in self.places:
            if server in rows:  # added or deleted meanwhile
                rows[server].states[eol.state] += 1
        return rows

    def aside(self, names=None):
        """What is set aside on all the servers, or None. `names`: only these components."""
        rows = [set(row.aside) for row in self.servers.values()]
        if names is not None:
            rows = [own & set(names) for own in rows]
        found = set().union(*rows)
        return Aside(len(found), sum(map(bool, rows))) if found else None

    @cached_property
    def compared(self):
        """The entries asked for, with the result of the comparison."""
        entries = [entry for entry in self.entries if self._is_asked(entry)]
        by_release = {}
        for entry in entries:
            by_release.setdefault(entry.release, []).append(entry)
        items, ordered = [], []
        for release, own in by_release.items():
            rows = [entry.row for entry in own]
            for entry, other in zip(own, vulns.summaries(release, rows), strict=True):
                items.append((release, entry.row, other))
                ordered.append(entry)
        for entry, result in zip(ordered, matching.summaries_of(items), strict=True):
            entry.cves, entry.doubts = result, doubts(result)
        return entries

    @cached_property
    def targets(self):
        """[(entries, item for `exemptions`)]: a version compared once is read once."""
        by_target = {}
        for entry in self.compared:
            row = entry.row
            if entry.cves.is_checked and (target := target_of(entry.release, row)):
                key = target, row.version, row.source_package, row.source_version, row.mark_tags
                by_target.setdefault(key, []).append(entry)
        return [(own, (own[0].release, own[0].row, key[0])) for key, own in by_target.items()]

    @cached_property
    def checked(self):
        """The entries asked for, with their CVEs."""
        found = exemptions.sorted_cves([item for _, item in self.targets])
        for (entries, _), own in zip(self.targets, found, strict=True):
            for entry in entries:
                entry.found, entry.marked, entry.minor, entry.apart = own
        for entry in self.compared:
            if entry.found is None:  # not checked: see its doubts
                entry.found, entry.marked, entry.minor, entry.apart = {}, {}, {}, {}
            is_active = self.components[entry.row.component_id].is_active
            entry.unsure = [
                *([UNIMPORTANT_UNKNOWN] if exemptions.is_unsure(entry.minor.values()) else []),
                *([] if is_active else [INACTIVE]),
            ]
        return self.compared

    @cached_property
    def apart(self):
        """{CVE: Found} counted apart on all of them. With the open ones, nothing is missing."""
        return apart_of(self.checked)

    @property
    def apart_servers(self):
        return {server for entry in self.checked if entry.apart for server in entry.servers}

    def of_cve(self, cve):
        """[(Entry, Found, mark or None)] where a CVE is open or marked."""
        found = exemptions.of_cve([item for _, item in self.targets], cve)
        return [
            (entry, *own)
            for (entries, _), own in zip(self.targets, found, strict=True)
            if own
            for entry in entries
        ]

    @cached_property
    def old_servers(self):
        """Keys, with the suspended ones."""
        return {pk for pk, row in self.servers.items() if row.is_old}

    @cached_property
    def versions(self):
        """[Version] by name. Without their CVEs: see `checked_versions`."""
        found = {}
        for server, entry, eol in self.places:
            row = entry.row
            component = self.components.get(row.component_id)
            if component is None:  # deleted meanwhile
                continue
            answer = eol.state, eol.date, eol.reason, eol.follows, eol.note
            key = row.component_id, row.version, answer
            version = found.setdefault(key, Version(component, row.version, eol))
            version.entries.setdefault(entry, []).append(server)
            if server in self.old_servers:
                version.old_servers.add(server)
        return sorted(
            found.values(), key=lambda item: (item.component.name.lower(), rank(item.version))
        )

    @property
    def checked_versions(self):
        return self.versions if self.checked else []

    @property
    def dated_at(self):
        """Date of the oldest data of CVEs that was compared."""
        dates = [entry.cves.dated_at for entry in self.checked if entry.cves.is_checked]
        return min(filter(None, dates), default=None)
