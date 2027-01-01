"""Look for something new, and write the messages of the notifications. Only the worker runs it."""

import hashlib
from dataclasses import dataclass, field
from datetime import timedelta

from django.db import transaction
from django.db.models import Min, Q
from django.utils import timezone

from catalog.models import Component
from collect.models import Installation
from dashboards import services as dashboards
from dashboards.fleet import Fleet
from inventory.models import Server, in_service
from jobs.models import Job
from jobs.services import ensure_running
from lifecycle import services as lifecycle
from lifecycle.state import State
from matching.choices import waiting as products_waiting
from nvd import services as nvd
from scores import services as scores
from system import backups
from vulns import services as vulns

from . import events
from .events import (
    BACKUP,
    CHANGES,
    CVE,
    DATA,
    EOL,
    INSTALLED,
    LATE,
    REMOVED,
    UPDATED,
    WAITING,
    Item,
    apart_line,
)
from .models import Known, Notification, Watch
from .rules import next_time

# Changes that come close together make one message.
PAUSE = timedelta(minutes=5)
# A date can pass without any job.
AT_MOST = timedelta(hours=1)
RECENT_JOBS = 200
MARGIN = timedelta(days=1)
NEW = timedelta(days=3)


def _enabled():
    return Notification.objects.filter(is_enabled=True, contact__is_enabled=True)


def _due(now):
    return _enabled().filter(Q(next_at=None) | Q(next_at__lte=now))


def is_due(now):
    if not _due(now).exists():
        return False
    watch = Watch.objects.first()
    if watch is None or watch.started_at is None:
        return True
    if now - watch.started_at < PAUSE:
        return False
    if now - watch.started_at > AT_MOST or _enabled().filter(next_at__lte=now).exists():
        return True
    last = Job.objects.exclude(type=Job.Type.NOTIFY).order_by("-pk")
    dates = last.values_list("finished_at", flat=True)[:RECENT_JOBS]
    return any(date and date > watch.started_at for date in dates)


def run(job):
    """Return the number of messages written."""
    now = timezone.now()
    # Before the work: one that fails is not tried again at once.
    Watch.objects.update_or_create(pk=1, defaults={"started_at": now})
    due = list(_due(now))
    news = read(due, now)
    written = 0
    for notification in due:
        with transaction.atomic():
            ensure_running(job)
            written += _tell(notification.pk, news, now)
    return written


@transaction.atomic
def change(notifications, save):
    """Call `save`, which changes the rules of these notifications, and return its result.

    What is new until now is told with the former rules. What exists is then recorded with the new
    ones, before anything else can come: nothing is lost between the two.
    """
    keys = sorted(notification.pk for notification in notifications)
    list(Notification.objects.select_for_update().filter(pk__in=keys).order_by("pk"))
    now = timezone.now()
    news = read(_enabled().filter(pk__in=keys), now)
    for pk in keys:
        _tell(pk, news, now)
    result = save()
    record_present(keys, now)
    return result


def record_present(keys, now=None):
    """What exists for these notifications is not new for them."""
    now = now or timezone.now()
    news = read(_enabled().filter(pk__in=keys), now)
    for pk in keys:
        _tell(pk, news, now, is_silent=True)


def _since(notification, now):
    return (notification.looked_at or now) - MARGIN


def _tell(pk, news, now, is_silent=False):
    """The messages of a notification, saved with what they tell: never one without the other."""
    notification = _enabled().select_for_update(of=["self"]).filter(pk=pk).first()
    if notification is None or notification.template not in news.items:
        return 0  # changed since the items were read
    event, tags = notification.template, list(notification.tags.values_list("pk", flat=True))
    allowed = None
    if notification.is_limited:
        allowed = frozenset(notification.tags.values_list("servers", flat=True)) - {None}
    ignored = set(notification.ignored.values_list("pk", flat=True))
    if event == CVE:
        _forget_fixed(notification, news)
    known = {
        row.key: (frozenset(row.servers), row.level)
        for row in notification.known.select_for_update()
    }
    threshold = notification.threshold if event == CVE else max(events.THRESHOLDS)
    days, since = notification.days if event == EOL else None, _since(notification, now)
    told = [
        item
        for item in news.items[event]
        if events.is_told(item, threshold, ignored, days) and (not item.date or item.date > since)
    ]
    new = events.select(told, known, allowed)
    written = []
    if new.lines and not is_silent:
        names = dict(Server.objects.order_by().values_list("pk", "name"))
        tag = tags[0] if notification.is_limited and len(tags) == 1 else None
        style = notification.grouping, new.lines, names, notification.title, notification.text
        note = events.apart_note(_number_apart(news, allowed, ignored)) if event == CVE else ""
        written = events.messages(event, *style, tag, note)
    for message in written:
        notification.deliveries.create(
            contact_id=notification.contact_id, event=event, **vars(message)
        )
    rows = [
        Known(
            notification=notification,
            key=key,
            servers=sorted(servers),
            level=level,
            told_at=now,
        )
        for key, (servers, level) in new.known.items()
    ]
    Known.objects.bulk_create(
        rows,
        batch_size=1000,
        update_conflicts=True,
        unique_fields=["notification", "key"],
        update_fields=["servers", "level", "told_at"],
    )
    values = {"looked_at": now}
    # After a long stop, the hour that was missed does not count: the next one does.
    if not is_silent or (notification.next_at and notification.next_at <= now):
        values["next_at"] = next_at(notification, now)
    Notification.objects.filter(pk=pk).update(**values)
    if event in CHANGES:  # older changes are not read any more
        notification.known.filter(told_at__lt=now - MARGIN).delete()
    return len(written)


def next_at(notification, now):
    zone = notification.time_zone
    return next_time(now, notification.frequency, notification.at, notification.weekday, zone)


def _number_apart(news, allowed, ignored):
    """Only of the software and of the servers that this notification can name."""
    own = [
        cves
        for component, servers, cves in news.apart
        if component not in ignored and (allowed is None or servers & allowed)
    ]
    return len(set().union(*own))


def _forget_fixed(notification, news):
    """A CVE that is certainly no longer on a server is told again when it comes back.

    One that is counted apart is still there: it is told when it becomes urgent, and only then.
    """
    present, is_settled = {item.key: item.servers for item in news.items[CVE]}, news.is_settled
    for component, servers, cves in news.apart:
        for cve in cves:
            key = f"{component}:{cve}"
            present[key] = present.get(key, frozenset()) | servers
    for row in notification.known.all():
        component = int(row.key.partition(":")[0])
        absent = set(row.servers) - present.get(row.key, frozenset())
        if gone := {server for server in absent if is_settled(component, server)}:
            row.servers = sorted(set(row.servers) - gone)
            if row.servers:
                row.save(update_fields=["servers"])
            else:
                row.delete()


def _settled(fleet):
    """Return a function: is everything known about the CVEs of this component on this server?

    After a failed collection, or before the comparison, a CVE that is not found is not fixed.
    """
    undetermined = {name for row in fleet.servers.values() for name in row.not_determined}
    keys = dict(Component.objects.filter(name__in=undetermined).values_list("name", "pk"))
    doubtful = {
        (keys.get(name), server)
        for server, row in fleet.servers.items()
        for name in row.not_determined
    }
    for entry in fleet.compared:
        if entry.doubts:
            doubtful |= {(entry.row.component_id, server) for server in entry.servers}
    # The CVEs of a decommissioned server are not fixed: after its return, they are not new.
    away = set(Server.objects.values_list("pk", flat=True)) - fleet.servers.keys()
    return lambda component, server: (
        server not in away
        and server not in fleet.old_servers
        and (component, server) not in doubtful
    )


# What exists now


@dataclass
class News:
    items: dict  # {template: [Item]}
    is_settled: object = None  # see _settled
    apart: list = field(default_factory=list)  # [(component, servers, {CVE})]: see fleet.apart_of


def read(notifications, now):
    """What exists for these notifications."""
    notifications = list(notifications)
    wanted = {notification.template for notification in notifications}
    if not wanted:
        return News({})
    fleet = Fleet()
    days = max((row.days for row in notifications if row.template == EOL), default=0)
    changes = [row for row in notifications if row.template in CHANGES]
    readers = {
        CVE: lambda: _cves(fleet),
        EOL: lambda: _ends(fleet, days),
        LATE: lambda: _late(fleet),
        WAITING: _waiting,
        DATA: _data,
        BACKUP: _backups,
    }
    items = {event: reader() for event, reader in readers.items() if event in wanted}
    if changes:
        items |= _changes(min(_since(row, now) for row in changes))
    if CVE not in wanted:
        return News(items)
    apart = [
        (entry.row.component_id, frozenset(entry.servers), set(entry.apart))
        for entry in fleet.checked
        if entry.apart
    ]
    return News(items, _settled(fleet), apart)


def _cves(fleet):
    """One for each CVE of a component, whatever its version: an update is nothing new."""
    found = {}
    for row in dashboards.cves(fleet):
        by_component = {}
        for entry in row.entries:
            by_component.setdefault(entry.row.component_id, []).append(entry)
        for component, entries in by_component.items():
            if component not in fleet.components:
                continue
            own = [entry.found[row.cve] for entry in entries]
            priority = own[0].priority
            is_exploited = any(item.is_exploited for item in own)
            exploited = ", known to be exploited" if is_exploited else ""
            text = f"{row.cve} {priority.label}{exploited}: {fleet.components[component]}"
            found[component, row.cve] = Item(
                key=f"{component}:{row.cve}",
                text=text,
                servers=frozenset(server for entry in entries for server in entry.servers),
                level=3 if is_exploited else 2 if priority.is_urgent else 1,
                order=(not is_exploited, *map(_sortable, row.order)),
                component=component,
                subject=str(fleet.components[component]),
                cve=row.cve,
                priority=priority.level,
                is_exploited=is_exploited,
                places=tuple(
                    (frozenset(entry.servers), entry.row.version, ", ".join(item.labels).lower())
                    for entry, item in zip(entries, own, strict=True)
                ),
            )
    return [*found.values(), *_apart(fleet)]


def _apart(fleet):
    """One for each version of a kernel without a known package, and not one for each CVE."""
    by_version = {}
    for entry in fleet.checked:
        if entry.apart and entry.row.component_id in fleet.components:
            key = entry.row.component_id, entry.row.version
            by_version.setdefault(key, []).append(entry)
    found = []
    for (component, version), entries in by_version.items():
        name = str(fleet.components[component])
        servers = frozenset(server for entry in entries for server in entry.servers)
        cves = frozenset().union(*(entry.apart for entry in entries))
        found.append(
            Item(
                key=f"{component}:{version[:150]}:apart",
                text=name,
                servers=servers,
                order=(True,),  # just after the CVEs known to be exploited
                component=component,
                subject=name,
                apart=cves,
                places=((servers, version, apart_line(len(cves))),),
            )
        )
    return found


def _sortable(part):
    return tuple(part) if isinstance(part, list) else part


def _ends(fleet, days):
    """One for each date: another version of the same cycle is nothing new, another date is."""
    today, found = fleet.now.date(), {}
    for version in fleet.versions:
        state, date = version.eol.state, version.eol.date
        is_near = state in (State.ENDING, State.SUPPORTED) and date and (date - today).days <= days
        if state == State.ENDED or is_near:
            name = State.ENDED.name if state == State.ENDED else State.ENDING.name
            found.setdefault((version.component.pk, name, date), []).append(version)
    items = []
    for (component, state, date), versions in found.items():
        is_over = state == State.ENDED.name
        label = f"end of life {'since' if is_over else 'on'} {date:%Y-%m-%d}" if date else "ended"
        # Without a date, nothing says that two versions end together.
        groups = [versions] if date else [[version] for version in versions]
        for own in groups:
            last = date.isoformat() if date else own[0].version[:100]
            name = str(own[0].component)
            items.append(
                Item(
                    key=f"{component}:{state}:{last}",
                    text=name,
                    servers=frozenset(server for version in own for server in version.servers),
                    order=(not is_over, name.lower(), last),
                    component=component,
                    subject=name,
                    days=None if is_over else (date - today).days,
                    places=tuple(
                        (frozenset(version.servers), version.version, label) for version in own
                    ),
                )
            )
    return items


def _changes(since):
    """A version that ends and another one that starts in the same collection: an update.

    A collection that failed ends nothing: see collect.rules.changes.
    """
    rows = Installation.objects.filter(Q(first_seen__gt=since) | Q(ended_at__gt=since))
    rows = in_service(rows, "server__").filter(server__is_suspended=False)
    rows = rows.select_related("component")
    found, unsure = {}, set()
    for row in rows:
        ends = (row.ended_at, 0, row.end_is_unsure), (row.first_seen, 1, row.start_is_unsure)
        for date, position, is_unsure in ends:
            if date and date > since:
                key = row.server_id, row.component, date
                found.setdefault(key, ([], []))[position].append(row)
                unsure |= {key} if is_unsure else set()
    is_first = _first_collections({server for server, _, _ in found})
    items, started = {event: [] for event in CHANGES}, {}
    for (server, component, date), (gone, new) in found.items():
        if is_first(server, date):
            started.setdefault((server, date), []).append(component)
            continue
        if (server, component, date) in unsure:
            continue
        # Only the revision of the package can have changed, or only where it comes from.
        texts = (
            lambda row: row.version,
            lambda row: row.full_version,
            lambda row: f"{row.full_version} ({row.get_origin_display()})",
        )
        for text in texts:
            before, after = (", ".join(sorted({text(row) for row in own})) for own in (gone, new))
            if before != after:
                break
        what = f"{before} → {after}" if gone and new else after or before
        kind = UPDATED if gone and new else INSTALLED if new else REMOVED
        items[kind].append(
            Item(
                key=f"{server}:{component.pk}:{date.isoformat()}",
                text=f"{component} {kind}: {what}",
                servers=frozenset([server]),
                order=(1, component.name.lower(), what),
                component=component.pk,
                subject=component.name,
                date=date,
            )
        )
    for (server, date), components in started.items():
        text = f"First collection, {len(set(components))} software found"
        key = f"{server}:first:{date.isoformat()}"
        one = Item(key, text, frozenset([server]), order=(0, "", text), date=date)
        items[INSTALLED].append(one)
    return items


def _first_collections(servers):
    """A function: is it the first collection of this server?"""
    rows = Job.objects.filter(type=Job.Type.COLLECT, status=Job.Status.DONE, server__in=servers)
    # Installations are deleted with their component: they are not enough.
    jobs = dict(rows.order_by().values_list("server").annotate(first=Min("finished_at")))
    first = Installation.objects.filter(server__in=servers).order_by()
    first = dict(first.values_list("server").annotate(first=Min("first_seen")))

    def is_first(server, date):
        end = jobs.get(server)
        return first.get(server) == date and not (end and end < date)

    return is_first


def _late(fleet):
    """A server that was just added is not late: it is told 3 days after its first request."""
    first = Job.objects.filter(type=Job.Type.COLLECT, created_at__lt=fleet.now - NEW)
    asked = set(first.order_by().values_list("server", flat=True).distinct())
    items = []
    for server, row in fleet.servers.items():
        if row.is_late and (row.last_success or server in asked):
            date = row.last_success
            text = f"Not collected since {date:%Y-%m-%d}" if date else "Never collected"
            key = f"{server}:{date.isoformat() if date else 'never'}"
            items.append(Item(key, text, frozenset([server]), order=(text,)))
    return items


def _mark(text):
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def _waiting():
    items = []
    keys = (
        in_service(Server.objects)
        .exclude(pending_host_key="")
        .values_list("pk", "pending_host_key")
    )
    for server, key in keys:
        text = "Host key to approve"
        items.append(Item(f"key:{server}:{_mark(key)}", text, frozenset([server]), order=(0, "")))
    if not nvd.is_confirmed():
        text = "NVD: confirm the first download. Without it, some CVEs are not found"
        items.append(Item("nvd", text, order=(0, text)))
    found = [(pk, "eol", "its end-of-life dates", "") for pk in lifecycle.waiting()]
    if nvd.imported_years():
        found += [(pk, "cve", "its CVEs", why) for pk, why in products_waiting().items()]
    names = dict(
        Component.objects.filter(pk__in=[row[0] for row in found]).values_list("pk", "name")
    )
    for pk, kind, what, why in found:
        if pk in names:
            text = f"{names[pk]}: choose the product of {what}"
            key = f"{kind}:{pk}:{_mark(why)}"
            items.append(Item(key, text, order=(1, text.lower()), component=pk, subject=names[pk]))
    return items


def _backups():
    return [Item(key[:200], text, order=(key,)) for key, text in backups.news()]


def _data():
    """What was imported once, and is too old now. Without it, no news would look like good news."""
    dates = lifecycle.data_status()
    nvd_data, epss = nvd.data_status(), scores.data_status()
    rows = [("endoflife.date", dates["dated_at"], dates["is_stale"])]
    rows += [
        (row["database"].label, row["source"].dated_at, row["is_old"])
        for row in vulns.data_status()
    ]
    rows += [("NVD", nvd_data["covered_until"], nvd_data["is_old"])]
    rows += [("EPSS", epss["file"] and epss["file"].published_at, epss["is_old"])]
    return [
        Item(
            f"{name}:{date.isoformat()}"[:200],
            f"{name}: last data of {date:%Y-%m-%d}",
            order=(name,),
        )
        for name, date, is_old in rows
        if is_old and date
    ]
