"""What the dashboards display, beside the lists of `services`."""

from collections import Counter
from datetime import timedelta

from django.urls import reverse

from catalog.pins import answer, applies_to
from collect.models import Installation, Pin, PinReading
from config.language import tr
from inventory.models import Server, in_service
from lifecycle import services as lifecycle
from lifecycle.state import MAX_SUPPORTED_AGE, State, add_months, cycle_of, is_last
from scores.rules import LABELS, Priority

from . import charts
from .charts import Part
from .fleet import FIELDS, apart_of, has_apart, levels_of
from .rules import LATE, SEVERITIES, STATES, severity

TOP = 8
DAYS = 30
MONTHS = 12
MOST_YEARS = 30  # a date such as 9999-12-31 means never
SINCE = {
    "2h": ("In the last 2 hours", timedelta(hours=2)),
    "6h": ("In the last 6 hours", timedelta(hours=6)),
    "24h": ("In the last 24 hours", timedelta(hours=24)),
    "7d": ("In the last 7 days", timedelta(days=7)),
}


# Parts of a chart


def by_state(numbers, url):
    """`numbers`: {State: number}. `url`: list that accepts ?state="""
    return [
        Part(state.value, numbers.get(state, 0), state.tone, f"{url}?state={key}")
        for key, state in STATES.items()
    ]


def by_priority(items, url=""):
    """`items`: Found of the CVEs. `url`: list that accepts priority="""
    return _by_level(Counter(item.priority.level for item in items), url)


def _by_level(numbers, url=""):
    return [
        Part(
            label,
            numbers[level],
            Priority(level).tone,
            f"{url}priority={level or 'none'}" if url else "",
        )
        for level, label in LABELS.items()
    ]


def by_severity(items, url):
    numbers = Counter(severity(item.priority.cvss) for item in items)
    names = {key: label for key, (label, _) in SEVERITIES.items()} | {"unknown": "Not known"}
    return [
        Part(label, numbers[key], f"s-{key}", f"{url}severity={key}")
        for key, label in names.items()
    ]


# Charts of the fleet


def most_affected(fleet, servers, cves):
    """(rankings of the software and of the servers) by number of open CVEs: see _ranking.

    `cves`: see services.server_cves."""
    software, names = {}, fleet.components
    for entry in fleet.checked:
        software.setdefault(entry.row.component_id, []).append(entry)
    software = {names[key]: (levels_of(entries), entries) for key, entries in software.items()}
    places = {
        servers[key]: (row.levels, row.entries)
        for key, row in cves.items()
        if row.entries and key in servers
    }
    return _ranking(software, "software_detail"), _ranking(places, "server_detail")


def _ranking(found, page):
    """`found`: {object: (Counter of its open CVEs by level of priority, its entries)}

    Return its first rows, and the number of the others that have CVEs counted apart: the page
    says it. One that only has such CVEs is before those that have none.
    """
    rows = [
        (-levels.total(), not has_apart(entries), item.name.lower(), item, levels, entries)
        for item, (levels, entries) in found.items()
    ]
    rows.sort(key=lambda row: row[:3])
    shown = [
        (item.name, reverse(page, args=[item.pk]), _by_level(levels), len(apart_of(entries)))
        for *_, item, levels, entries in rows[:TOP]
    ]
    return charts.ranking(shown), sum(not row[1] for row in rows[TOP:])


def first_seen(cves, now):
    """Open CVEs by the day when they were first found, for the last days."""
    today = now.date()
    numbers = Counter(row.first_at.date() for row in cves if row.first_at)
    days = [today - timedelta(days=number) for number in range(DAYS - 1, -1, -1)]
    points = [
        (f"{day:%d %b}" if number % 7 == 1 else "", f"{day:%Y-%m-%d}", numbers[day], "")
        for number, day in enumerate(days)
    ]
    return charts.columns(points, "accent")


def coming(versions, today):
    """Versions by the month when their support ends."""
    first = today.replace(day=1)
    numbers = Counter(
        version.eol.date.replace(day=1)
        for version in versions
        if version.eol.date and version.eol.date > today
    )
    points = []
    for number in range(MONTHS):
        month = add_months(first, number)
        points.append((f"{month:%b}", f"{month:%B %Y}", numbers[month], ""))
    return charts.columns(points, "ending")


# Last published version


LAST = {True: "yes", False: "no", None: "unknown"}


def provider_of(version):
    """The least certain one of the installations: nothing is judged for the other ones."""
    providers = {provider(entry.row) for entry in version.entries}
    return next((name for name in ("distribution", "") if name in providers), "other")


def provider(row):
    """Empty when a package can come from the distribution. The rest never does."""
    return row.provider if row.origin == "package" else "other"


def last_answer(version, eol, now, provider="other"):
    """Is it the last version of its cycle? A distribution corrects its own version."""
    if eol.follows or provider == "distribution":
        return "distribution"
    if eol.is_borrowed:
        return "borrowed"
    result, source = is_last(version, eol.latest), eol.latest_source
    if result and not (source and source.dated_at and now - source.dated_at <= MAX_SUPPORTED_AGE):
        return "unknown"  # another one may be published since
    # Without a certain provider, the corrections may already be there.
    return LAST[None if result is False and not provider else result]


# Rows about installations


class Places:
    """Everything known about installations, whatever the server."""

    def __init__(self, fleet):
        self.fleet = fleet
        self.known = {
            (server, *(getattr(entry.row, name) for name in FIELDS)): (entry, eol)
            for server, entry, eol in fleet.places
        }

    def rows(self, installations):
        """An installation that just changed is displayed as not known, until the next page."""
        found = []
        for row in installations:
            key = (row.server_id, *(getattr(row, name) for name in FIELDS))
            entry, eol = self.known.get(key, (None, None))
            last = (
                last_answer(row.version, eol, self.fleet.now, provider(row)) if eol else "unknown"
            )
            found.append({"row": row, "entry": entry, "eol": eol, "last": last})
        return found


def _today(components, servers):
    """(lifecycle.Context, {server key: its system}) for installations that ended."""
    systems = lifecycle.system_components()
    context, current = lifecycle.Context(components | systems), {}
    names = ["server_id", "component_id", "version"]
    rows = Installation.objects.filter(ended_at=None, component__in=systems, server__in=servers)
    for row in rows.only(*names).order_by():
        current.setdefault(row.server_id, []).append(row)
    return context, {server: context.system_of(own) for server, own in current.items()}


def former_states(rows):
    """[EolState] of the values of FIELDS of installations that ended: [(server key, values)].

    The same answers as `former`, for a whole list: there can be hundreds of thousands of them, and
    each different one is only read once.
    """
    component = FIELDS.index("component_id")
    context, systems = _today({row[component] for _, row in rows}, {server for server, _ in rows})
    known, found = {}, []
    for server, values in rows:
        key = values, systems.get(server)
        if key not in known:
            row = Installation(**dict(zip(FIELDS, values, strict=True)))
            known[key] = context.state(row, key[1])
        found.append(known[key])
    return found


def former(rows):
    """Installations that ended: their state today, on the system that the server has now."""
    context, systems = _today({row.component_id for row in rows}, {row.server_id for row in rows})
    found = []
    for row in rows:
        eol = context.state(row, systems.get(row.server_id))
        last = last_answer(row.version, eol, context.now, provider(row))
        found.append({"row": row, "entry": None, "eol": eol, "last": last})
    return found


# History


def history(rows, period, seen):
    """Timeline of the versions of one server: one line for each component.

    `seen`: nothing is known after it. The end of the period, or the last collection when it is old.
    None when no collection is known: the last time that each version was seen counts.
    """
    lines = {}
    for item in rows:
        row, eol = item["row"], item["eol"]
        ended = row.ended_at or seen or row.last_seen
        until = "until" if row.ended_at else "still installed on"
        until = f"{until} {ended:%Y-%m-%d}"
        state = eol.state if eol else State.UNKNOWN
        title = f"{row.component} {row.version}: from {row.first_seen:%Y-%m-%d}, {until}. {state}"
        span = charts.Span(row.first_seen.date(), ended.date(), state.tone, title, row.version)
        lines.setdefault(row.component.name, []).append(span)
    found = [
        {"label": name, "spans": charts.spans(period, sorted(own, key=lambda item: item.start))}
        for name, own in sorted(lines.items(), key=lambda item: item[0].lower())
    ]
    return [line for line in found if line["spans"]]


# Calendar


def published_cycles(component, versions):
    """The cycles that are used, or that are not at their end: where to go."""
    used, cycles = {}, lifecycle.cycles_of(component)
    names = [name for name, eol in cycles if eol.source.is_manual]
    for version in versions:
        if name := version.eol.cycle or cycle_of(version.version, names):
            used.setdefault(name, set()).add(version.version)
    return [
        {"name": name, "eol": eol, "versions": sorted(used.get(name, ()))}
        for name, eol in cycles
        if eol.state != State.ENDED or name in used or eol.source.is_manual
    ]


def left_out(versions, period, today, with_ended):
    """{"ended", "later", "unknown"}: number of versions that `deadlines` does not list, and why.

    Every version is in the list or in one of these numbers.
    """
    counts = Counter()
    for version in versions:
        date, is_ended = version.eol.date, version.eol.state == State.ENDED
        if date and date > period.end:
            counts["later"] += 1
        elif (date and date <= today and not with_ended) or (not date and is_ended):
            counts["ended"] += 1
        elif not date:
            counts["unknown"] += 1
    return counts


def deadlines(versions, today, months, with_ended, servers=0):
    """(period, lines): one for each component and cycle whose support ends in the period.

    `months`: 0 for every date.
    """
    if months:
        last = add_months(today, months)
    else:
        last = max((row.eol.date for row in versions if row.eol.date), default=today)
        last = min(max(last, add_months(today, 6)), add_months(today, 12 * MOST_YEARS))
    period = charts.Period(add_months(today, -(months or 12)) if with_ended else today, last)
    lines = {}
    for version in versions:
        eol = version.eol
        if not eol.date or eol.date > period.end or (eol.date <= today and not with_ended):
            continue
        cycle = (
            f"{version.version}, follows {eol.follows}"
            if eol.follows
            else (eol.cycle or version.version)
        )
        key = eol.date, version.component.name.lower(), version.component, cycle
        line = lines.setdefault(key, {"versions": [], "servers": set(), "eol": eol})
        line["versions"].append(version.version)
        line["servers"] |= version.servers
    found = []
    for (date, _, component, cycle), line in sorted(lines.items(), key=lambda item: item[0][:2]):
        name = f"{component} {tr(cycle) if line['eol'].follows else cycle}"
        found.append(
            {
                "component": component,
                "cycle": cycle,
                "label": name,
                "date": date,
                "eol": line["eol"],
                "servers": len(line["servers"]),
                "share": charts.share_text(len(line["servers"]), servers),
                "versions": sorted(set(line["versions"])),
                "spans": charts.support(
                    period,
                    date,
                    name,
                    "supported" if date <= today else line["eol"].state.tone,
                    line["eol"].release_date if not line["eol"].follows else None,
                ),
            }
        )
    return period, found


# Pins


def reading_of(server):
    return PinReading.objects.filter(server=server).first()


def pins_of(row, pins):
    """[(pin, answer)] of an installation: see catalog.pins.answer. Only packages have pins."""
    if row.origin != "package":
        return []
    found = [(pin, answer(pin, row.name, row.source_package, row.full_version)) for pin in pins]
    return [item for item in found if item[1]]


def with_components(pins):
    """Add to each pin the installed packages that it concerns: [(installation, answer)]."""
    packages = {}
    rows = Installation.objects.filter(
        ended_at=None, origin="package", server__in={pin.server_id for pin in pins}
    ).select_related("component")
    for row in rows:
        packages.setdefault(row.server_id, []).append(row)
    for pin in pins:
        own = [(row, pins_of(row, [pin])) for row in packages.get(pin.server_id, [])]
        found = [(row, result[0][1]) for row, result in own if result]
        # An expression would be repeated for each package, without saying anything about it.
        pin.installed = [item for item in found if item[1] != "expression"]
        pin.is_expression = applies_to(pin.package, "") is None
    return pins


def readings_of(servers):
    """What is known about the pins of these servers. None: every one of those in service."""
    if servers is None:
        return in_service(PinReading.objects.all(), "server__")
    return PinReading.objects.filter(server__in=servers)


def pin_readings(now, servers=None):
    """Numbers of the servers by what is known about their pins."""
    known = readings_of(servers)
    states = Counter(known.values_list("state", flat=True))
    read = known.filter(state=PinReading.State.READ)
    # Not read by a recent collection: the pins may have changed.
    old = read.filter(read_at__lte=now - LATE).count()
    if servers is None:
        every = in_service(Server.objects.all())
    else:
        every = Server.objects.filter(pk__in=servers)
    return {
        "read": states[PinReading.State.READ],
        "absent": states[PinReading.State.ABSENT],
        "failed": states[PinReading.State.FAILED],
        "never": every.filter(pin_reading=None).count(),
        "old": old,
        "servers": read.filter(server__in=Pin.objects.values("server")).count(),
    }
