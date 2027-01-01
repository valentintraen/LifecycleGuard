"""What each list contains, for its page and for its file: they cannot be different (DSH-15).

`filters`: the cleaned data of the form of the page. `sort`: the column of its address.
"""

from datetime import timedelta
from types import SimpleNamespace

from django.db.models.functions import Lower
from django.utils import timezone

from collect.models import Installation, Pin
from config.sorting import Ordered, Sorting
from inventory.models import in_service
from matching.versions import rank

from . import boards, charts, columns, services
from .columns import Line
from .fleet import FIELDS, Fleet
from .rules import is_version


def _component(filters):
    component = filters.get("component")
    return component and [component.pk]


def _version_line(row):
    return Line(
        component=row.component.name,
        version=row.version,
        eol=row.eol,
        entries=list(row.entries),
        is_active=row.component.is_active,
        servers=len(row.servers),
        is_old=row.old_servers >= set(row.servers),
    )


def software(filters, sort=""):
    fleet, sorting = Fleet(services.servers_of(filters)), Sorting(columns.SOFTWARE, sort)
    rows = services.versions(fleet.checked_versions, filters)
    rows = sorting.apply(rows, _version_line)
    return SimpleNamespace(fleet=fleet, rows=rows, sorting=sorting)


def cves(filters, sort=""):
    servers = services.servers_of(filters)
    fleet = Fleet(servers, _component(filters), filters.get("version", ""))
    sorting = Sorting(columns.CVE_LIST, sort)
    rows = sorting.apply(services.cves(fleet, filters))
    return SimpleNamespace(fleet=fleet, rows=rows, sorting=sorting)


def calendar(filters):
    fleet = Fleet(services.servers_of(filters))
    versions = services.versions(fleet.versions, {"q": filters.get("q")})
    today = fleet.now.date()
    months, with_ended = filters.get("months"), bool(filters.get("ended"))
    months = 6 if months is None else months
    period, rows = boards.deadlines(versions, today, months, with_ended, len(fleet.servers))
    return SimpleNamespace(
        fleet=fleet, versions=versions, period=period, today=today, with_ended=with_ended, rows=rows
    )


def end_of_life(filters, sort=""):
    servers = services.servers_of(filters)
    fleet = Fleet(servers, _component(filters), filters.get("version", ""))
    rows = services.versions(fleet.versions, {"state": filters.get("state")})
    rows.sort(key=lambda row: row.component.name.lower())
    sorting = Sorting(columns.END_OF_LIFE, sort)
    rows = sorting.apply(rows, _version_line)
    return SimpleNamespace(fleet=fleet, rows=rows, sorting=sorting)


def _place_line(item, is_old=False):
    row, entry = item["row"], item["entry"]
    return Line(
        component=row.component.name,
        version=row.version,
        eol=item["eol"],
        entries=entry and [entry],
        is_active=row.component.is_active,
        is_old=is_old,
    )


def server(filters, sort=""):
    """`filters`: with a server."""
    chosen = filters["server"]
    fleet = Fleet([chosen.pk])
    cves = services.server_cves(fleet)[chosen.pk]  # the rows have their CVEs
    installed = chosen.installations.filter(ended_at=None).select_related("component")
    if text := filters.get("q"):
        installed = installed.filter(component__name__icontains=text.strip())
    rows = boards.Places(fleet).rows(installed)
    pins = list(chosen.pins.all())
    for item in rows:
        item["pins"] = boards.pins_of(item["row"], pins)
    rows.sort(key=lambda item: (item["row"].component.name.lower(), rank(item["row"].version)))
    sorting = Sorting(columns.SERVER_SOFTWARE, sort)
    is_old = chosen.pk in fleet.old_servers
    rows = sorting.apply(rows, lambda item: _place_line(item, is_old))
    reading = boards.reading_of(chosen)
    return SimpleNamespace(fleet=fleet, cves=cves, reading=reading, rows=rows, sorting=sorting)


def pins(filters):
    rows = Pin.objects.select_related("server", "server__pin_reading")
    rows = rows.prefetch_related("server__tags")
    rows = rows.order_by(Lower("server__name"), "package", "pk")
    # A server that was chosen by its name can be decommissioned: its page says it.
    chosen, servers = filters.get("server"), services.servers_of(filters)
    if chosen:
        rows = rows.filter(server=chosen)
    elif servers is None:
        rows = in_service(rows, "server__")
    else:
        rows = rows.filter(server__in=servers)
    if text := filters.get("q"):
        rows = rows.filter(package__icontains=text.strip())
    asked = [chosen.pk] if chosen else servers
    return SimpleNamespace(rows=rows, readings=boards.pin_readings(timezone.now(), asked))


def places(filters, sort=""):
    component, wanted = filters.get("component"), filters.get("version", "")
    servers = services.servers_of(filters)
    fleet = Fleet(servers, _component(filters), wanted)
    is_removed = filters.get("status") == "removed"
    date = "ended_at" if is_removed else "first_seen"
    rows = Installation.objects.filter(ended_at__isnull=not is_removed)
    if component:
        rows = rows.filter(component=component)
    if servers is not None:
        rows = rows.filter(server__in=servers)
    else:
        rows = in_service(rows, "server__")
    if since := filters.get("since"):
        rows = rows.filter(**{f"{date}__gt": fleet.now - boards.SINCE[since][1]})
    rows = (
        rows.select_related("server", "component")
        .prefetch_related("server__tags")
        .order_by(f"-{date}", "-pk")
    )
    if wanted:
        keys = [pk for pk, text in rows.values_list("pk", "version") if is_version(text, wanted)]
        rows = rows.filter(pk__in=keys)
    sorting = Sorting(columns.places(is_removed), sort)
    if sorting.column:
        keys = [pk for pk, _ in sorting.apply(_place_lines(fleet, rows, date, sorting), _second)]
        rows = Ordered(rows, keys)
    return SimpleNamespace(fleet=fleet, is_removed=is_removed, rows=rows, sorting=sorting)


def _second(pair):
    return pair[1]


def _place_lines(fleet, rows, date, sorting):
    """[(key, Line)]: only what the sorting reads, and never 40,000 complete installations."""
    needs_eol, needs_cves = sorting.name == "eol", sorting.name == "cves"
    known = {}
    if (needs_eol and date != "ended_at") or needs_cves:
        if needs_cves:
            fleet.checked  # noqa: B018 - the entries receive their CVEs
        known = {
            (server, *(getattr(entry.row, name) for name in FIELDS)): (entry, eol)
            for server, entry, eol in fleet.places
        }
    names = ["pk", date, "server__name", "component__name", "component__is_active"]
    found, keys, version = [], [], FIELDS.index("version")
    rows = rows.values_list(*names, "server_id", *FIELDS)
    for pk, at, server, component, is_active, server_id, *values in rows:
        entry, eol = known.get((server_id, *values), (None, None))
        line = Line(
            component=component,
            version=values[version],
            eol=eol,
            entries=[entry] if entry and needs_cves else None,
            is_active=is_active,
            server=server,
            date=at,
            is_old=server_id in fleet.old_servers,
        )
        found.append((pk, line))
        keys.append((server_id, tuple(values)))
    if needs_eol and date == "ended_at":
        for (_, line), eol in zip(found, boards.former_states(keys), strict=True):
            line.eol = eol
    return found


def describe_places(selection, rows):
    """What is known about these installations of `places`."""
    if selection.is_removed:
        return boards.former(rows)
    if not rows:
        return []
    selection.fleet.checked  # noqa: B018 - the entries receive their CVEs
    return boards.Places(selection.fleet).rows(rows)


def history(filters):
    """`filters`: with a server."""
    chosen, now = filters["server"], timezone.now()
    days = timedelta(days=filters.get("days") or 90)
    fleet = Fleet([chosen.pk])
    state, is_old = fleet.servers[chosen.pk], chosen.pk in fleet.old_servers
    rows = chosen.installations.select_related("component").order_by("-first_seen", "-pk")
    if text := filters.get("q"):
        rows = rows.filter(component__name__icontains=text.strip())
    return SimpleNamespace(
        fleet=fleet,
        period=charts.Period((now - days).date(), now.date()),
        state=state,
        is_old=is_old,
        seen=state.last_success if is_old else now,
        rows=rows,
    )


def changes(filters):
    period = timedelta(days=filters.get("days") or 1)
    servers = services.servers_of(filters)
    return SimpleNamespace(rows=services.changes(timezone.now(), period=period, servers=servers))
