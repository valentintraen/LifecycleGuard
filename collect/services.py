"""Collect the versions installed on a server."""

import hashlib

from django.utils import timezone

from catalog.detection import State
from catalog.models import Component, Detector
from catalog.services import Probe
from inventory import ssh
from inventory.models import CONNECTION_HELP, ConnectionStatus, Server
from inventory.services import contact
from jobs.models import Job
from jobs.services import ensure_running
from vulns import services as vulns

from .models import Installation, Pin, PinReading
from .rules import changes, is_aside, mute, outcome, problem, without_ignored

# Less than jobs.services.MAX_DURATION, even if a first host key is accepted on the way.
COLLECTION_TIMEOUT = 120
MAX_COLLECTIONS = 100  # read to know when a component was last determined


def run(job):
    """Run by the worker: return the status of the job, a message and the unknown components."""
    server = Server.objects.select_related("profile").get(pk=job.server_id)
    if why := server.why_not_contacted:
        return Job.Status.FAILED, f"The server is {why}: it is not contacted."
    components = list(Component.objects.filter(is_active=True).prefetch_related("detectors"))
    uses_sudo = bool(server.profile and server.profile.docker_uses_sudo)
    names = [
        detector.target
        for component in components
        for detector in component.detectors.all()
        if detector.type == Detector.Type.PACKAGE
    ]
    outcomes, unknown, system, release = {}, [], "", ""
    suggested = {}  # see _clues
    pins, is_reliable = (None, "Not read."), False

    def detect(target):
        nonlocal system, release, pins, is_reliable
        outcomes.clear()
        suggested.clear()
        try:
            with ssh.connect(target, COLLECTION_TIMEOUT) as session:
                probe = Probe(session, uses_sudo, names)
                system, release = probe.system, probe.release
                for component in components:
                    detectors = component.detectors.all()
                    results = [(detector.type, probe.detect(detector)) for detector in detectors]
                    suggested[component.pk] = {
                        _signature(detector)
                        for detector, (_, row) in zip(detectors, results, strict=True)
                        if row.state == State.UNKNOWN and (row.has_clue or not row.cause)
                    }
                    outcomes[component.pk] = outcome(results)
                is_reliable = probe.is_reliable
                pins = probe.pins()
        except ssh.ConnectionFailed as failure:
            return failure.status, failure.host_key
        return ConnectionStatus.OK, ""

    def save(current):
        ensure_running(job)
        ignored = {component.pk: component.ignored_if_present_id for component in components}
        kept = without_ignored(outcomes, ignored)
        _save(current, kept, components)
        _save_pins(current, *pins)
        if system:
            current.os = "".join(char for char in system if char.isprintable())[:200]
            current.release = release
            current.save(update_fields=["os", "release"])
        known, seen = _seen(current)
        # What was found but hidden has no installation: it was seen all the same.
        masked = _last_masked(server) | {
            pk for pk, own in outcomes.items() if own.found and not kept[pk].found
        }
        # A clue is not forgotten when the software then breaks more: only "absent" removes it.
        clues = _clues(server, components, outcomes, suggested)
        seen |= masked | clues.keys()
        why = problem(outcomes, _last_mute(server, components), known, is_reliable)
        memory = {
            "mute": sorted(mute(outcomes)),
            "masked": sorted(masked),
            "clues": {str(pk): sorted(own) for pk, own in clues.items()},
        }
        Job.objects.filter(pk=job.pk).update(problem=why, memory=memory)
        for component in components:
            own = kept[component.pk]
            if not own.reason:
                continue
            item = {"key": component.pk, "component": component.name, "reason": own.reason}
            if own.causes:
                item["causes"] = sorted(own.causes)
            if not why and is_aside(own, component.pk in seen):
                item["aside"] = True
            unknown.append(item)

    status = contact(job.author, server, detect, save)
    if status is None:
        return Job.Status.FAILED, "The server was modified during the collection."
    if status != ConnectionStatus.OK:
        return Job.Status.FAILED, f"{status.label}. {CONNECTION_HELP[status]}"
    # After the end of the transaction: a problem here must not lose the versions.
    vulns.check(release, list(server.installations.filter(ended_at=None)))
    return Job.Status.DONE, "", unknown


def _save_pins(server, found, reason):
    """After a failure, the former pins are kept with their date."""
    now, state = timezone.now(), PinReading.State.FAILED
    values = {"checked_at": now, "reason": reason}
    if not reason:
        state = PinReading.State.ABSENT if found is None else PinReading.State.READ
        values["read_at"] = now
        server.pins.all().delete()
        Pin.objects.bulk_create([Pin(server=server, **vars(pin)) for pin in found or []])
    PinReading.objects.update_or_create(server=server, defaults=values | {"state": state})


def _save(server, outcomes, components):
    """Called in the transaction that locks the server, after the end of the SSH connection."""
    now = timezone.now()
    # A component can have been deleted meanwhile.
    locked = Component.objects.select_for_update(no_key=True).order_by("pk")
    existing = set(locked.filter(pk__in=outcomes).values_list("pk", flat=True))
    known = {pk: {} for pk in existing}
    for row in Installation.objects.filter(server=server, component__in=existing, ended_at=None):
        known[row.component_id][row.origin, row.full_version] = row
    updated, created = [], []
    last, hidden = _last_known(server, components), _last_hidden(server, components)
    for pk, rows in known.items():
        is_new = pk not in last
        # What hid it was there the last time: it could already be there too.
        is_start_unsure = is_new or (pk in hidden and hidden[pk] > last[pk])
        is_start_unsure = is_start_unsure or outcomes[pk].is_doubtful
        is_end_unsure = is_new or outcomes[pk].is_hidden
        change = changes(rows, outcomes[pk])
        for key, found in change.seen.items():
            row = rows[key]
            row.name, row.version = found.name, found.version
            row.source_package, row.source_version = found.source, found.source_version
            row.provider, row.repository = found.provider, found.repository
            row.last_seen = now
            updated.append(row)
        for key in change.closed:
            rows[key].ended_at, rows[key].end_is_unsure = now, is_end_unsure
            updated.append(rows[key])
        for (origin, full_version), found in change.opened.items():
            created.append(
                Installation(
                    server=server,
                    component_id=pk,
                    origin=origin,
                    name=found.name,
                    version=found.version,
                    full_version=full_version,
                    source_package=found.source,
                    source_version=found.source_version,
                    provider=found.provider,
                    repository=found.repository,
                    first_seen=now,
                    last_seen=now,
                    start_is_unsure=is_start_unsure,
                )
            )
    fields = ["name", "version", "source_package", "source_version", "provider", "repository"]
    fields += ["last_seen", "ended_at", "end_is_unsure"]
    Installation.objects.bulk_update(updated, fields, batch_size=500)
    Installation.objects.bulk_create(created, batch_size=500)


def _seen(server):
    """(components with an open installation, those already seen on this server)

    One whose last installation was closed by an admin does not count as seen: they decided.
    """
    rows = Installation.objects.filter(server=server)
    known = set(rows.filter(ended_at=None).values_list("component", flat=True))
    ended = rows.exclude(ended_at=None).order_by("ended_at", "pk")
    last = dict(ended.values_list("component", "closing_reason"))
    return known, known | {pk for pk, reason in last.items() if not reason}


def _last_masked(server):
    """Components found once on this server while another one hid them, kept by each collection."""
    done = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE, server=server)
    last = done.order_by("-pk").first()
    return set(last.memory.get("masked", ())) if last else set()


def _signature(detector):
    values = detector.type, detector.target, detector.pattern, detector.container_command
    return hashlib.sha256("\0".join(values).encode()).hexdigest()[:16]


def _clues(server, components, outcomes, found):
    """{component key: signatures of the detectors that suggested it once}

    `found`: those of this collection. A clue is not forgotten when the software breaks more. It
    ends with a certain answer, when its own detector is changed or removed, or when an admin
    closes the installation. A component that is not active keeps its clues.
    """
    done = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE, server=server)
    last, former = done.order_by("-pk").first(), {}
    if last:
        former = {int(key): set(rows) for key, rows in last.memory.get("clues", {}).items()}
        rows = Installation.objects.filter(
            server=server, ended_at__gte=last.finished_at or last.started_at
        )
        for pk in rows.exclude(closing_reason="").values_list("component", flat=True):
            former.pop(pk, None)
    for component in components:
        own = outcomes[component.pk]
        kept = former.pop(component.pk, set())
        kept &= {_signature(detector) for detector in component.detectors.all()}
        if own.reason and not own.found and (kept := kept | found.get(component.pk, set())):
            former[component.pk] = kept
    return former


def _last_mute(server, components):
    """Components whose commands said nothing in the last normal collection, or None without any.

    With those whose detectors changed since: their silence is not a change of the server.
    """
    done = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE, server=server)
    last = done.filter(problem="").order_by("-pk").first()
    if last is None:
        return None
    dates = {row.pk: row.detection_changed_at for row in components}
    return set(last.memory["mute"]) | {
        pk for pk, date in dates.items() if date and date >= last.started_at
    }


def _last_known(server, components):
    """{component key: end of the last collection that could tell if it was on this server}

    With the same detectors as now. For the other components, what is found or no longer found is
    perhaps not a change of the server.
    """
    done = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE, server=server)
    rows = done.order_by("-pk").values_list("started_at", "finished_at", "unknown")
    waiting, found = {row.pk: row for row in components}, {}
    for start, end, unknown in rows[:MAX_COLLECTIONS]:
        # A component can have another name since. Older collections only wrote the name.
        keys = {item.get("key", item["component"]) for item in unknown}
        for pk, component in list(waiting.items()):
            changed = component.detection_changed_at
            if changed and start <= changed:
                del waiting[pk]
            elif pk not in keys and component.name not in keys:
                found[pk] = end or start
                del waiting[pk]
        if not waiting:
            break
    return found


def _last_hidden(server, components):
    """{component key: last time that the one that hides it was on this server}"""
    hiding = {row.pk: row.ignored_if_present_id for row in components if row.ignored_if_present_id}
    rows = Installation.objects.filter(server=server, component__in=set(hiding.values()))
    now, dates = timezone.now(), {}
    for component, end in rows.values_list("component", "ended_at"):
        dates[component] = max(end or now, dates.get(component, end or now))
    return {pk: dates[other] for pk, other in hiding.items() if other in dates}
