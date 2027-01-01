"""Discovery of the software that no component watches (CAT-9)."""

from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from django.db import transaction
from django.utils import timezone

from audit.log import record
from catalog import commands as catalog
from catalog import packages
from catalog.detection import Detection, State
from catalog.models import Component, Detector
from collect.models import Installation
from inventory import ssh
from inventory.models import CONNECTION_HELP, ConnectionStatus, Server, in_service
from inventory.services import contact
from jobs.models import Job
from jobs.services import ensure_running

from . import commands, reading
from .models import Sighting, Source, SourceReading, Suggestion

TIMEOUT = 120
MAX_OUTPUT = 500_000  # characters: a longer answer is cut, and is then unknown
MAX_PACKAGES = 2_000_000

Kind = Suggestion.Kind


class Unknown(Exception):
    """This source cannot be read: what was known about it is kept."""


@dataclass
class Item:
    version: str = ""
    source: str = ""
    services: set = field(default_factory=set)
    ports: set | None = None


@dataclass
class Read:
    """`items` is None when nothing could be read. With items and a reason, some are missing."""

    items: dict | None = None  # {(kind, name): Item}
    reason: str = ""
    others: tuple = ()


# On the server


def _ask(session, command, what, limit=MAX_OUTPUT, statuses=(0,)):
    """The text of an answer, or Unknown: a cut answer is never read."""
    seconds = catalog.COMMAND_SECONDS + 5
    output = session.run(catalog.limited(command), seconds=seconds, limit=limit)
    if output.is_truncated:
        raise Unknown(f"{what}: the answer is too long.")
    if output.timed_out or output.exit_status in (124, 137):
        raise Unknown(f"{what}: stopped after {catalog.COMMAND_SECONDS} seconds.")
    if output.exit_status not in statuses:
        raise Unknown(f"{what}: the command failed or is not available.")
    return output.text


def _understood(read, text, what):
    try:
        return read(text)
    except ValueError as error:
        raise Unknown(f"{what}: the answer is not usable, {error}.") from None


def _installed(session):
    """(owners of the files, {name: Found}, why they are not complete)."""
    manager = _ask(session, commands.MANAGER, "Packages").strip()
    if manager == "none":
        return {}, {}, "The packages of this system cannot be read: its services have none here."
    if manager not in packages.LIST_COMMANDS:
        raise Unknown("Packages: the answer is not usable, unexpected system.")
    text = _ask(session, packages.LIST_COMMANDS[manager], "Packages", MAX_PACKAGES)
    found = {row.name: row for row in _understood(packages.PARSERS[manager], text, "Packages")}
    text = _ask(session, commands.OWNERS[manager], "Packages of the services", MAX_PACKAGES)
    return _understood(reading.OWNERS[manager], text, "Packages of the services"), found, ""


def _read_services(session, ports, is_sure):
    """`ports`: {service: ports}, or None when they are not known. `is_sure`: all of them."""
    text = _ask(session, commands.SERVICES, "Services")
    units, refused = _understood(reading.services, text, "Services")
    owners, installed, reason = _installed(session)
    items = {}
    for unit in units:
        package = reading.owner_of(unit, owners)
        if package is None:
            refused += 1
            continue
        key = (Kind.PACKAGE, package) if package else (Kind.SERVICE, unit.name)
        item = items.setdefault(key, Item())
        if row := installed.get(package):
            item.version = reading.version(row.full_version)
            item.source = row.source if reading.PACKAGE.fullmatch(row.source) else ""
        item.services.add(unit.name)
        own = ports.get(unit.name, set()) if ports is not None else set()
        if own or (ports is not None and is_sure):
            item.ports = (item.ports or set()) | own
    if refused and not reason:
        reason = f"Services left out, whose name or package has unexpected characters: {refused}."
    return Read(items, reason)


def _versions(found):
    """Of the containers of one image. `?`: one of them is not known, or the list is cut."""
    known = sorted(found - {""})
    kept = []
    for text in known:  # never a part of a version: 1.2 is not 1.25
        if len(", ".join([*kept, text])) > 97:
            break
        kept.append(text)
    is_whole = "" not in found and len(kept) == len(known)
    return ", ".join(kept if is_whole or not known else [*kept, "?"])


def _read_containers(session, use_sudo):
    """The stopped containers too, when they can be listed."""

    def containers(every):
        command = catalog.list_containers_command(use_sudo, every)
        seconds = catalog.COMMAND_SECONDS + 5
        output = session.run(command, seconds=seconds, limit=MAX_OUTPUT)
        return catalog.read_containers(output, use_sudo, every)

    found, reason = containers(True), ""
    if isinstance(found, Detection) and found.state == State.UNKNOWN:
        if use_sudo:  # the script gives everything or nothing
            raise Unknown(found.reason)
        found, why = containers(False), found.reason
        if isinstance(found, Detection) and found.state == State.UNKNOWN:
            raise Unknown(found.reason or why)
        reason = (
            "The stopped containers could not be listed: docker ps -aq --no-trunc must be allowed."
        )
    versions, refused = {}, 0
    for row in found if isinstance(found, list) else ():
        if not reading.is_image(row.repository):
            refused += 1
            continue
        text = reading.version(catalog.container_version(row, "") or row.tag)
        versions.setdefault((Kind.IMAGE, row.repository), set()).add(text)
    if refused and not reason:
        reason = f"Containers whose image has no usable name, left out: {refused}."
    if len(versions) > reading.MOST:
        raise Unknown("Docker images: the answer is too long.")
    items = {key: Item(_versions(own)) for key, own in versions.items()}
    return Read(items, reason)


def discover(session, use_sudo):
    """{source: Read}. One that fails does not stop the others."""
    found, ports, unclear = {}, None, set()
    try:
        text = _ask(session, commands.SOCKETS, "Ports")
        ports, unclear = _understood(reading.sockets, text, "Ports")
        reason = f"Ports whose program could not be read: {len(unclear)}." if unclear else ""
        found[Source.PORTS] = Read({}, reason)
    except Unknown as error:
        found[Source.PORTS] = Read(None, str(error))
    for source, read in (
        (Source.SERVICES, lambda: _read_services(session, ports, not unclear)),
        (Source.CONTAINERS, lambda: _read_containers(session, use_sudo)),
    ):
        try:
            found[source] = read()
        except Unknown as error:
            found[source] = Read(None, str(error))
    if ports is not None:
        items = (found[Source.SERVICES].items or {}).values()
        explained = set().union(*(item.ports or () for item in items))
        others = set().union(unclear, *ports.values()) - explained
        found[Source.PORTS].others = tuple(sorted(others, key=_port_order))
    return found


def run(job):
    """Run by the worker: see jobs.services."""
    server = Server.objects.select_related("profile").get(pk=job.server_id)
    if why := server.why_not_contacted:
        return Job.Status.FAILED, f"The server is {why}: it is not contacted."
    uses_sudo = bool(server.profile and server.profile.docker_uses_sudo)
    found = {}

    def attempt(target):
        found.clear()
        try:
            with ssh.connect(target, TIMEOUT) as session:
                found.update(discover(session, uses_sudo))
        except ssh.ConnectionFailed as failure:
            return failure.status, failure.host_key
        return ConnectionStatus.OK, ""

    def save(current):
        ensure_running(job)
        _save(current, found)

    status = contact(job.author, server, attempt, save)
    if status is None:
        return Job.Status.FAILED, "The server was modified during the discovery."
    if status != ConnectionStatus.OK:
        return Job.Status.FAILED, f"{status.label}. {CONNECTION_HELP[status]}"
    unread = sum(bool(row.reason) for row in found.values())
    return Job.Status.DONE, f"Sources not read, or not completely: {unread}." if unread else ""


# In the database


KINDS = {Source.SERVICES: [Kind.PACKAGE, Kind.SERVICE], Source.CONTAINERS: [Kind.IMAGE]}


def _save(server, found):
    """In the transaction that locks the server. What could not be read keeps what was known."""
    now = timezone.now()
    keeps_ports = found[Source.PORTS].items is None
    if found[Source.SERVICES].items is None:  # the former services still explain their ports
        known = Sighting.objects.filter(server=server).values_list("ports", flat=True)
        explained = set().union(*(ports or () for ports in known))
        ports = found[Source.PORTS]
        ports.others = tuple(port for port in ports.others if port not in explained)
    for source, read in found.items():
        values = {"checked_at": now, "reason": read.reason[:300]}
        if read.items is not None:
            values |= {"read_at": now, "others": list(read.others)}
        SourceReading.objects.update_or_create(server=server, source=source, defaults=values)
        if read.items is None or source not in KINDS:
            continue
        names = [Suggestion(kind=kind, name=name) for kind, name in sorted(read.items)]
        Suggestion.objects.bulk_create(names, ignore_conflicts=True)
        rows = Suggestion.objects.filter(kind__in=KINDS[source], name__in=[n.name for n in names])
        keys = {(row.kind, row.name): row.pk for row in rows}
        former = Sighting.objects.filter(server=server, suggestion__kind__in=KINDS[source])
        ports = dict(former.values_list("suggestion", "ports")) if keeps_ports else {}
        if not read.reason:  # only a complete answer says that something is no longer there
            former.exclude(suggestion__in=[keys[key] for key in read.items]).delete()
        Sighting.objects.bulk_create(
            [
                Sighting(
                    suggestion_id=keys[key],
                    server=server,
                    version=item.version,
                    source=item.source,
                    services=sorted(item.services),
                    ports=ports.get(keys[key])
                    if item.ports is None
                    else sorted(item.ports, key=_port_order),
                    seen_at=now,
                )
                for key, item in read.items.items()
            ],
            update_conflicts=True,
            unique_fields=["suggestion", "server"],
            update_fields=["version", "source", "services", "ports", "seen_at"],
        )


def _port_order(text):
    protocol, _, number = text.partition("/")
    return int(number), protocol


# What the page displays


@dataclass
class Row:
    suggestion: Suggestion
    sightings: list
    # Declared from this suggestion, or with the same name, and nothing says that it found it there.
    namesake: Component | None = None

    @property
    def key(self):
        return self.suggestion.pk

    @property
    def versions(self):
        return sorted({row.version for row in self.sightings})

    @property
    def services(self):
        return sorted({name for row in self.sightings for name in row.services})

    @property
    def ports(self):
        return sorted({port for row in self.sightings for port in row.ports or ()}, key=_port_order)

    @property
    def has_unknown_ports(self):
        return any(row.ports is None for row in self.sightings)


def _watchers():
    """What the active components look for: (patterns of packages, patterns of images)."""
    rows = Detector.objects.filter(component__is_active=True)
    targets = {Detector.Type.PACKAGE: set(), Detector.Type.DOCKER: set()}
    for type_, target in rows.filter(type__in=targets).values_list("type", "target"):
        targets[type_].add(target)
    return targets[Detector.Type.PACKAGE], targets[Detector.Type.DOCKER]


def _found():
    """{(server, component, type of the detector)}: what the active components found."""
    rows = in_service(Installation.objects.filter(ended_at=None), "server__")
    rows = rows.filter(component__is_active=True)
    return set(rows.values_list("server", "component", "origin"))


def _is_run_by(row, components, installed):
    """`docker --version` found the software whose service comes from the package `docker.io`."""
    if row.suggestion.kind != Kind.PACKAGE:
        return False
    own = (components.get(name.lower()) for name in row.services)
    command = Detector.Type.COMMAND
    # All of them: another service of the same package can be one that nobody watches.
    return bool(row.services) and all(
        one and (row.server_id, one.pk, command) in installed for one in own
    )


def _is_found(row, declared, same, installed):
    """A container `redis` is not the package `redis` of its server: nobody would read its version.

    A page does not say which one answers: it is only enough for what was declared from this line.
    """
    type_ = Detector.Type
    is_image = row.suggestion.kind == Kind.IMAGE
    types = [type_.DOCKER] if is_image else [type_.PACKAGE, type_.COMMAND]
    if declared:
        types.append(type_.HTTP)
    return bool(same) and any((row.server_id, same.pk, it) in installed for it in types)


def _watched_sources():
    """{(server, source package)} of the packages that an active component found."""
    rows = in_service(Installation.objects.filter(ended_at=None), "server__")
    rows = rows.filter(origin=Detector.Type.PACKAGE, component__is_active=True)
    return set(rows.exclude(source_package="").values_list("server", "source_package"))


def suggestions():
    """The Rows that no component watches, ignored ones included."""
    package_targets, image_targets = _watchers()
    sources = _watched_sources()
    components = {row.name.lower(): row for row in Component.objects.all()}
    by_key, installed = {row.pk: row for row in components.values()}, _found()
    found, looked_for = {}, {}
    rows = in_service(Sighting.objects.all(), "server__")
    for row in rows.select_related("suggestion", "server").order_by("server__name"):
        kind, name = row.suggestion.kind, row.suggestion.name
        if (key := row.suggestion_id) not in looked_for:
            looked_for[key] = (
                any(catalog.image_matches(name, target) for target in image_targets)
                if kind == Kind.IMAGE
                else kind == Kind.PACKAGE and any(fnmatchcase(name, it) for it in package_targets)
            )
        short = name.rpartition("/")[2].lower()
        declared = by_key.get(row.suggestion.component_id)
        same = declared or components.get(short)
        if (
            looked_for[key]
            or (row.source and (row.server_id, row.source) in sources)
            or _is_found(row, declared, same, installed)
            or _is_run_by(row, components, installed)
        ):
            continue
        one = found.setdefault(key, Row(row.suggestion, [], same))
        one.sightings.append(row)
    return sorted(found.values(), key=lambda one: (one.suggestion.name.lower(), one.key))


@dataclass
class Gaps:
    """What the list cannot contain: "not known" is never "nothing found"."""

    never: list  # servers that no discovery read
    unread: list  # SourceReading with a reason
    failed: list  # (server, message of the last job)
    others: list  # SourceReading of the ports whose program is not a service

    def __bool__(self):
        return bool(self.never or self.unread or self.failed)


def is_searched():
    """Was something ever looked for on a server in service? Else, an empty list says nothing."""
    return in_service(SourceReading.objects.exclude(read_at=None), "server__").exists()


def gaps():
    servers = {row.pk: row for row in in_service(Server.objects.all())}
    readings = SourceReading.objects.filter(server__in=servers).select_related("server")
    readings = list(readings.order_by("server__name", "source"))
    read = {row.server_id for row in readings}
    jobs = Job.objects.filter(type=Job.Type.DISCOVER, server__in=servers)
    last = jobs.exclude(status__in=Job.ACTIVE).order_by("server_id", "-pk").distinct("server_id")
    return Gaps(
        [row for pk, row in servers.items() if pk not in read],
        [row for row in readings if row.reason],
        [
            (servers[job.server_id], job.message)
            for job in last
            if job.status in (Job.Status.FAILED, Job.Status.INTERRUPTED)
        ],
        [row for row in readings if row.others],
    )


@transaction.atomic
def ignore(author, keys, is_ignored):
    """Return the number of suggestions that changed. An ignored one can be suggested again."""
    rows = Suggestion.objects.select_for_update().filter(pk__in=keys)
    rows = list(rows.filter(ignored_at__isnull=is_ignored).order_by("pk"))
    if not rows:
        return 0
    now = timezone.now() if is_ignored else None
    Suggestion.objects.filter(pk__in=[row.pk for row in rows]).update(ignored_at=now)
    action = "suggestions ignored" if is_ignored else "suggestions no longer ignored"
    names = [row.name for row in rows[:50]] + (["…"] if len(rows) > 50 else [])
    details = {"names": ", ".join(names)}
    record(author, action, None, details, name=f"{len(rows)} suggestions", kind="suggestion")
    return len(rows)


def declaration(suggestion):
    """What the form of a new component gets from it: (its name, its detector or None).

    Checked again here, whatever the database has. Nothing is saved or run by it.
    """
    name = suggestion.name
    if suggestion.kind == Kind.PACKAGE and reading.PACKAGE.fullmatch(name):
        return name, {"type": Detector.Type.PACKAGE, "target": name}
    if suggestion.kind == Kind.IMAGE and reading.is_image(name):
        return name.rpartition("/")[2], {"type": Detector.Type.DOCKER, "target": name}
    if suggestion.kind == Kind.SERVICE and reading.SERVICE.fullmatch(name):
        # Nothing says how to ask for its version: the admin writes the command.
        return name, {"type": Detector.Type.COMMAND}
    return "", None
