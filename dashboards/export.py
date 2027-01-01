"""The lists in a file (DSH-15): the whole filtered list, with the calculation of its page.

A cell is never empty, and never 0 for what is not known: see `value`.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from itertools import islice

from django import forms as django_forms
from django.conf import settings
from django.db import connection
from django.utils import timezone, translation

from accounts import scope
from config.files import TooManyRows, csv_lines, workbook
from config.language import tr
from exemptions.rules import APART
from inventory.forms import ServerFilterForm
from inventory.models import Server
from inventory.search import describe, sorted_servers
from lifecycle import services as lifecycle
from nvd import services as nvd
from scores import services as scores
from scores.rules import LABELS
from vulns import services as vulns

from . import advice, boards, forms, tables
from .rules import INACTIVE, LATE, SEVERITIES, is_old, severity

UNKNOWN, NOT_KNOWN, NOTHING = "Unknown", "Not known", "—"
YES, NO, NONE = "Yes", "No", "None"
NOT_COMPLETE = "Not complete"
MISSING = "Some versions can be missing."
OUTDATED = (
    "Collected before the last change of the catalog: a new software was perhaps not looked for."
)
LIMITED = "Only those that your account can see."
BATCH = 1000


@dataclass(frozen=True)
class Raw:
    """A text that comes from a server, a person or a public file: it is never translated."""

    text: str


def raw(text):
    return Raw(str(text)) if text not in (None, "") else None


def raws(texts):
    return raw(", ".join(map(str, texts))) or NOTHING


def value(cell):
    """What is written: a number or a text, in the language of the person. None: not known."""
    if cell is None:
        return tr(NOT_KNOWN)
    if isinstance(cell, Raw):
        return cell.text
    if isinstance(cell, bool):
        return tr(YES if cell else NO)
    if isinstance(cell, int | float):
        return cell
    if isinstance(cell, datetime):
        return f"{cell.astimezone(UTC):%Y-%m-%d %H:%M}"
    if isinstance(cell, date):
        return f"{cell:%Y-%m-%d}"
    if isinstance(cell, list | tuple):
        return " ".join(str(value(part)) for part in cell) or NOTHING
    return tr(cell) if cell else NOTHING


# Cells shared by several lists

STATE = ["State", "End of life", "Why"]
LAST = "Last of its cycle?"
ANSWERS = {
    "yes": YES,
    "no": NO,
    "distribution": ("Not compared", "The distribution corrects its own version"),
    "borrowed": ("Not compared", "Its dates are the ones of another product"),
}
CVES = ["Open CVEs", *LABELS.values(), "Known to be exploited"]
CVES += ["Counted apart: kernel without a known package", "Marked as not concerned"]
CVES += ["Marked, and known to be exploited", "Unimportant CVEs", "Are the CVEs complete?"]
CVES += ["Why the CVEs are not complete"]
REMOVED = "Not counted: no longer installed"
CLOSED = "Not counted: closed by an admin"


def _state(eol):
    if eol is None:
        return [UNKNOWN, None, NOTHING]
    follows = [f"Follows {eol.follows}"] if eol.follows else []
    return [eol.state.value, eol.date, [part for part in (eol.reason, *follows, eol.note) if part]]


def _last(answer):
    found = ANSWERS.get(answer, UNKNOWN)
    return f"{tr(found[0])}: {tr(found[1])}" if isinstance(found, tuple) else found


def _cves(item, only_fixed):
    """`item`: an entry or a version of the fleet. None: it changed while the file was written."""
    is_empty = item is None or not (item.found or item.marked or item.minor or item.apart)
    if item is None or (item.is_unchecked and not item.is_compared and is_empty):
        word = UNKNOWN if item is None else "Not checked"
        return [*[word] * (len(CVES) - 2), NO, list(item.reasons) if item else None]
    reasons = [*item.reasons, *([advice.ONLY_FIXED] if only_fixed else [])]
    # "0" would be read as "none", when some CVEs can be missing.
    none = UNKNOWN if reasons else 0
    levels = {label: number for label, number, _ in item.priorities}
    numbers = [len(item.found), *(levels.get(label, 0) for label in LABELS.values())]

    def used(number, cves):
        if any(found.is_exploited is None for found in cves.values()):
            return f"{number} or more" if number else UNKNOWN
        return number or none

    # A CVE known to be exploited is always P1: without this answer, their number is a minimum.
    total, urgent, *others = numbers
    return [
        total or none,
        used(urgent, {**item.found, **item.minor}),
        *(number or none for number in others),
        used(item.exploited, {**item.found, **item.minor}),
        len(item.apart) or none,
        len(item.marked) or none,
        used(item.marked_exploited, item.marked),
        len(item.minor) or none,
        not reasons and not item.apart,
        [*reasons, *([APART] if item.apart else [])],
    ]


def _entry(item):
    entry = item["entry"]
    only_fixed = entry is not None and advice.is_only_fixed(entry)
    return _cves(entry, only_fixed)


def _tags(server):
    return raw(", ".join(tag.name for tag in server.tags.all())) or NONE


def _names(keys, names):
    return raws(sorted((names[key] for key in keys if key in names), key=str.lower))


def _named(server):
    """Its name, and when and by whom it was decommissioned: a line can be read alone."""
    if not server.decommissioned_at:
        return raw(server.name)
    return raw(f"{server.name} ({tr(server.decommissioned_text)})")


def _server_names():
    return {server.pk: _named(server).text for server in Server.objects.all()}


# Lists. Each one gives its rows, and what can be missing from them.


def _missing(fleet, component=None):
    """See templates/dashboards/missing_numbers.html. `component`: the only one of the list."""
    own, found = tables.services.missing(fleet, component), []
    if own.is_unknown:
        found.append("No collection has succeeded yet: nothing is known.")
    if own.is_inactive:
        found.append(INACTIVE)
    if own.old:
        found.append(f"Servers never collected, or not for more than 3 days: {own.old}.")
    if own.outdated and component:
        found.append(
            f"Servers whose last collection did not look for this component: {own.outdated}."
        )
    elif own.outdated:
        found.append(
            "Servers collected before the last change of the catalog, where a new software was "
            f"perhaps not looked for: {own.outdated}."
        )
    if own.undetermined and component:
        found.append(
            f"Servers whose last collection could not determine this component: {own.undetermined}."
        )
    elif own.undetermined:
        found.append(
            "Servers whose last collection could not determine some components: "
            f"{own.undetermined}."
        )
    if own.imprecise:
        found.append(
            "Installed versions that are not precise enough to know if they are the one of the "
            f"filter: {own.imprecise}."
        )
    return [*([MISSING, *found] if found else []), *_aside(fleet, component)]


def _aside(fleet, component=None):
    found = fleet.aside(component and [component.name])
    text = "Components without any sign of their presence, set aside, not verified"
    return [f"{text}: {found.components} (servers: {found.servers})."] if found else []


def _missing_on(server, fleet):
    """The same, for a list of a single server."""
    state = fleet.servers[server.pk]
    if not state.last_success:
        found = ["Never collected: nothing is known about this server."]
    elif server.pk in fleet.old_servers:
        found = [
            f"Not collected since {state.last_success:%Y-%m-%d}: its versions may have changed."
        ]
    else:
        found = []
    if state.is_outdated:
        found.append(OUTDATED)
    if state.undetermined:
        found.append(f"Not determined by the last collection: {', '.join(state.undetermined)}.")
    found = [MISSING, *found] if found else []
    if server.decommissioned_at:
        found.insert(0, f"This server was {server.decommissioned_text}. It is counted nowhere.")
    if state.aside:
        found.append(f"Set aside, not verified: {', '.join(state.aside)}.")
    return found


def _software(filters, sort):
    found = tables.software(filters, sort)

    def rows():
        for row in found.rows:
            yield [
                raw(row.component.name),
                raw(row.version),
                *_state(row.eol),
                *_cves(row, row.only_fixed),
                len(row.servers),
                len(row.old_servers),
            ]

    return rows(), _missing(found.fleet), found.sorting


def _cve_list(filters, sort):
    found, names = tables.cves(filters, sort), _server_names()
    components, notes = found.fleet.components, []
    gaps = tables.services.gaps(found.fleet, filters.get("component"))
    if gaps.is_empty:
        notes.append(
            "No version of any software is known for this selection: nothing was compared."
        )
    if gaps.is_unchecked:
        notes.append("Some versions are not checked, or not completely")
    if gaps.is_only_fixed:
        notes.append(
            "For the systems of the Red Hat family, the CVEs without a fix are not published by "
            "their database."
        )
    if number := tables.services.exploited_unknown(found.fleet):
        notes.append(f"Open CVEs for which it is not known if they are exploited: {number}.")
        notes.append("Their priority can be too low: a CVE known to be exploited is always P1.")
    if number := tables.services.unimportant_unknown(found.fleet):
        notes.append(
            f"Unimportant for the distribution, without knowing if they are exploited: {number}."
        )
    if notes:
        notes.insert(0, "Some CVEs can be missing from this list")
    if filters.get("counted") == tables.services.APART:
        notes.append("This list only has the CVEs of the kernels without a known package.")
        notes.append(APART)
    elif number := tables.services.apart_like(found.fleet, filters):
        notes.append(f"CVEs counted apart, that are not in this list: {number}.")
        notes.append(APART)
    is_apart = filters.get("counted") == tables.services.APART
    split = tables.services.split_like if is_apart else lambda *_: tables.services.split(found.rows)
    if number := split(found.fleet, filters):
        notes.append(f"Open CVEs that are also counted apart on other servers: {number}.")
    notes.append(
        "The CVEs marked as not concerned are not in this list, nor those that a distribution "
        "considers unimportant, unless they are known to be exploited."
    )

    def rows():
        for row in found.rows:
            priority = row.found.priority
            band = severity(priority.cvss)
            keys = {(item.row.component_id, item.row.version) for item in row.entries}
            own = {(components[key].name, version) for key, version in keys}
            yield [
                raw(row.cve),
                priority.text,
                None if priority.epss is None else raw(priority.epss_text),
                None if priority.percentile is None else raw(priority.percentile_text),
                priority.cvss,
                raw(priority.cvss_version),
                SEVERITIES[band][0] if band in SEVERITIES else None,
                row.found.is_exploited,
                raws(tr(label) for label in row.results),
                row.first_at,
                raws(f"{name} {version}" for name, version in sorted(own)),
                len(row.servers),
                _names(row.servers, names),
                len(row.apart_servers),
                _names(row.apart_servers, names),
            ]

    return rows(), [*notes, *_missing(found.fleet, filters.get("component"))], found.sorting


def _end_of_life(filters, sort):
    found, names = tables.end_of_life(filters, sort), _server_names()

    def rows():
        for row in found.rows:
            eol = row.eol
            answer = boards.last_answer(row.version, eol, found.fleet.now, boards.provider_of(row))
            yield [
                raw(row.component.name),
                raw(row.version),
                raw(eol.cycle),
                eol.release_date,
                *_state(eol),
                _last(answer),
                raw(eol.latest),
                eol.latest_date,
                len(row.servers),
                _names(row.servers, names),
            ]

    return rows(), _missing(found.fleet, filters.get("component")), found.sorting


def _calendar(filters):
    found = tables.calendar(filters)

    def rows():
        for row in found.rows:
            eol = row["eol"]
            yield [
                row["date"],
                eol.state.value,
                raw(row["component"].name),
                raw(row["cycle"]),
                eol.release_date,
                raws(row["versions"]),
                "Follows the distribution" if eol.follows else raw(eol.latest),
                eol.support or "Date entered by a person",
                eol.note,
                row["servers"],
            ]

    left, notes = boards.left_out(found.versions, found.period, found.today, found.with_ended), []
    if number := left["ended"]:
        notes.append(f"Versions already at end of life, not in this list: {number}.")
    if number := left["later"]:
        notes.append(f"Versions with a later date, not in this list: {number}.")
    if number := left["unknown"]:
        notes.append(f"Versions without a known date, not in this list: {number}.")
    return rows(), [*notes, *_missing(found.fleet)]


def _servers(filters, params):
    _, servers, sorting = sorted_servers(params)
    found_at = timezone.now()

    def rows():
        found = servers.iterator(chunk_size=BATCH)
        while batch := list(islice(found, BATCH)):
            states = describe([server.pk for server in batch])
            for server in batch:
                state = states.get(server.pk)
                is_known = state is not None and state.last_success is not None
                waits = server.pending_host_key and "Host key to approve"
                yield [
                    _named(server),
                    state.state.value if state else UNKNOWN,
                    state.unknown if is_known else UNKNOWN,
                    raws(state.undetermined) if is_known else UNKNOWN,
                    raws(state.aside) if is_known else UNKNOWN,
                    (state.last_success or "Never") if state else UNKNOWN,
                    not is_old(state.last_success, found_at) if state else UNKNOWN,
                    raw(server.address),
                    server.port,
                    _tags(server),
                    raw(server.profile or "") or NONE,
                    server.is_suspended,
                    raw(tr(server.decommissioned_text)) if server.decommissioned_at else NO,
                    server.get_connection_status_display() or waits or "Not tested",
                ]

    return rows(), [], sorting


PINS = {
    "followed": "Followed",
    "forbidden": "Forbidden version",
    "different": "Not followed",
    "expression": "Not compared",
}


def _pin(answer):
    return tr(PINS.get(answer, "Not a version"))


def _pins_of(item, reading):
    if item["row"].origin != "package":
        return "Not a package"
    if not reading or reading.state == "failed":
        return UNKNOWN
    if reading.state == "absent":
        return "No APT"
    found = [f"{_pin(answer)}: {pin.pin}" for pin, answer in item["pins"]]
    return raw(", ".join(found)) or "No pin"


def _server(filters, sort):
    found = tables.server(filters, sort)

    def rows():
        for item in found.rows:
            row, eol = item["row"], item["eol"]
            yield [
                raw(row.component.name),
                raw(row.version),
                raw(row.full_version),
                row.first_seen,
                *_state(eol),
                _last(item["last"]),
                "Follows the distribution" if eol and eol.follows else raw(eol and eol.latest),
                *_entry(item),
                _pins_of(item, found.reading),
                row.get_origin_display(),
                raw(row.name),
            ]

    notes = [*_missing_on(filters["server"], found.fleet), *_pin_notes(found.reading)]
    return rows(), notes, found.sorting


RECENT_PINS = "Read in the last 3 days"


def _pin_notes(reading):
    if reading is None:
        return ["The pins of this server were never read"]
    if reading.state == "failed":
        return ["The last reading of the APT pins failed: they are not known."]
    if timezone.now() - reading.read_at >= LATE:
        day = f"{reading.read_at:%Y-%m-%d}"
        return [f"APT pins read on {day}: they may have changed."]
    return []


def _reading(pin):
    return _state_of(pin.server.pin_reading)


def _state_of(reading):
    if reading.state == "failed":
        return "The last reading failed: it may have changed"
    if timezone.now() - reading.read_at >= LATE:
        return "Read more than 3 days ago: it may have changed"
    return RECENT_PINS


def _pin_list(filters):
    found = tables.pins(filters)

    def rows():
        source = found.rows.iterator(chunk_size=BATCH)
        while batch := list(islice(source, BATCH)):
            for pin in boards.with_components(batch):
                installed = [
                    f"{row.component} {row.version} ({_pin(answer)})"
                    for row, answer in pin.installed
                ]
                nothing = "No component of this server"
                if pin.is_expression:
                    nothing = "Regular expression: not compared"
                yield [
                    _named(pin.server),
                    _tags(pin.server),
                    raw(pin.package),
                    raw(pin.pin),
                    NONE if pin.priority is None else pin.priority,
                    raw(", ".join(installed)) or nothing,
                    raw(pin.file),
                    pin.server.pin_reading.read_at,
                    _reading(pin),
                ]

    readings, notes = found.readings, []
    if chosen := filters.get("server"):
        reading = boards.reading_of(chosen)
        if reading is None:
            notes = ["The pins of this server were never read"]
        elif (text := _state_of(reading)) != RECENT_PINS:
            reason = [reading.reason] if reading.reason else []
            notes = ["Some pins can be missing from this list", text, *reason]
        elif reading.state == "absent":
            notes = ["No APT"]
    elif number := readings["never"] + readings["failed"] + readings["old"]:
        notes = [
            "Some pins can be missing from this list",
            f"Servers never read, in failure, or read more than 3 days ago: {number}.",
        ]
    return rows(), notes


def _places(filters, sort):
    found = tables.places(filters, sort)
    old = found.fleet.old_servers

    def rows():
        source = found.rows.iterator(chunk_size=BATCH)
        while batch := list(islice(source, BATCH)):
            for item in tables.describe_places(found, batch):
                row = item["row"]
                gone = [CLOSED if row.closing_reason else REMOVED] * len(CVES)
                cves = gone if found.is_removed else _entry(item)
                yield [
                    _named(row.server),
                    _tags(row.server),
                    row.server_id not in old,
                    raw(row.component.name),
                    row.get_origin_display(),
                    raw(row.version),
                    row.first_seen,
                    row.ended_at or "Still installed",
                    *_state(item["eol"]),
                    _last(item["last"]),
                    *cves,
                ]

    return rows(), _missing(found.fleet, filters.get("component")), found.sorting


def _history(filters):
    found = tables.history(filters)

    def still(row):
        """The last date is the one of the server, or of the version if no collection is known."""
        date = found.seen or row.last_seen
        return f"Still installed on {date:%Y-%m-%d}" if found.is_old else "Still installed"

    def rows():
        source = found.rows.iterator(chunk_size=BATCH)
        while batch := list(islice(source, BATCH)):
            for item in boards.former(batch):
                row = item["row"]
                yield [
                    raw(row.component.name),
                    row.get_origin_display(),
                    raw(row.name),
                    raw(row.version),
                    row.first_seen,
                    row.ended_at or still(row),
                    *_state(item["eol"]),
                    _last(item["last"]),
                ]

    notes = _missing_on(filters["server"], found.fleet)
    if number := found.rows.exclude(closing_reason="").count():
        notes.append(f"Versions closed by an admin, without being seen as removed: {number}.")
    return rows(), notes


def _changes(filters):
    found = tables.changes(filters)

    def rows():
        for moment, change, row in found.rows:
            yield [
                raw(row.component.name),
                raw(row.full_version),
                _named(row.server),
                change,
                moment,
            ]

    return rows(), ["A server that was not collected shows no change."]


@dataclass(frozen=True)
class Table:
    title: str
    page: str  # name of its address
    form: type
    make: Callable  # (filters) -> (rows, notes)
    columns: list
    needs_server: bool = False
    always: tuple = ()  # filters that limit the list even when nobody chose them
    unused: tuple = ()  # fields of the page that do not change its list
    is_sorted: bool = False  # by a column: `make` receives it, and also returns the Sorting


RECENT = "Collected in the last 3 days"
TABLES = {
    "software": Table(
        "Software",
        "software_list",
        forms.VersionFilterForm,
        _software,
        ["Component", "Version", *STATE, *CVES, "Servers", "Servers not collected for 3 days"],
        is_sorted=True,
    ),
    "places": Table(
        "Where software is installed",
        "dashboard_places",
        forms.PlaceFilterForm,
        _places,
        [
            *["Server", "Tags", RECENT, "Component", "Found by", "Version", "Detected", "Removed"],
            *[*STATE, LAST, *CVES],
        ],
        always=("status",),
        is_sorted=True,
    ),
    "end-of-life": Table(
        "End of life by software",
        "dashboard_eol",
        forms.EolFilterForm,
        _end_of_life,
        [
            *["Component", "Version", "Cycle", "Release of the cycle", *STATE, LAST],
            *["Last published", "Date of the last published", "Servers", "Names of the servers"],
        ],
        is_sorted=True,
    ),
    "calendar": Table(
        "End-of-life calendar",
        "calendar",
        forms.CalendarFilterForm,
        _calendar,
        [
            *["End of life", "State", "Component", "Cycle", "Release of the cycle"],
            *["Versions in use", "Last published", "What ends", "Note", "Servers"],
        ],
        always=("months", "ended"),
    ),
    "cves": Table(
        "CVEs",
        "cve_list",
        forms.CveFilterForm,
        _cve_list,
        [
            *["CVE", "Priority", "EPSS", "Percentile of EPSS", "CVSS"],
            *["Version of CVSS", "Severity"],
            *["Known to be exploited", "Result", "First seen", "Components"],
            *["Servers", "Names of the servers"],
            *["Other servers where it is counted apart", "Names of these other servers"],
        ],
        is_sorted=True,
    ),
    "servers": Table(
        "Servers",
        "server_list",
        ServerFilterForm,
        _servers,
        [
            *["Name", "State", "Versions with an unknown state", "Components not determined"],
            "Components set aside, not verified",
            *["Last collection", RECENT, "Address", "Port", "Tags", "SSH profile"],
            *["Suspended?", "Decommissioned?", "Connection"],
        ],
        is_sorted=True,
    ),
    "server": Table(
        "Software of a server",
        "dashboard_server",
        forms.ServerBoardForm,
        _server,
        [
            *["Component", "Version", "Full version", "Since", *STATE, LAST, "Last published"],
            *[*CVES, "APT pin", "Found by", "Name"],
        ],
        needs_server=True,
        is_sorted=True,
    ),
    "pins": Table(
        "APT pins",
        "dashboard_pins",
        forms.PinFilterForm,
        _pin_list,
        [
            *["Server", "Tags", "Package", "Pin", "Priority", "Installed component", "File"],
            *["Read on", "State of the reading"],
        ],
    ),
    "history": Table(
        "History of a server",
        "dashboard_history",
        forms.HistoryForm,
        _history,
        ["Component", "Found by", "Name", "Version", "From", "To", *STATE, LAST],
        needs_server=True,
        unused=("days",),
    ),
    "changes": Table(
        "Last changes",
        "change_list",
        forms.ChangeFilterForm,
        _changes,
        ["Component", "Version", "Server", "Change", "Date (UTC)"],
        always=("days",),
    ),
}


class Refused(Exception):
    """The file would not be the list that the person asked for."""


def _filter_text(field, chosen, is_always):
    if is_always and chosen in (None, ""):  # the first choice is the one that applies
        return tr(field.choices[0][1])
    if chosen in (None, ""):
        return ""
    if isinstance(field, django_forms.ModelChoiceField):
        return str(chosen)
    if isinstance(field, django_forms.ChoiceField):
        return tr(dict(field.choices).get(chosen, chosen))
    return str(chosen)


def _filters(table, form):
    """[(label, chosen value)]"""
    found = [
        (
            field.label,
            _filter_text(
                field.field, form.cleaned_data.get(field.name), field.name in table.always
            ),
        )
        for field in form
        if (field.name in form.data or field.name in table.always)
        and field.name not in table.unused
    ]
    return [(tr(label), text) for label, text in found if text]


def _ages():
    """[(data, its date, a warning or "")]: without them, an old list looks like good news."""
    old = "More than 7 days old: it may have changed since."
    late = "More than one day old: it may have changed since."  # the NVD changes all the time
    eol, epss = lifecycle.data_status(), scores.data_status()
    cves, file = nvd.data_status(), epss["file"]
    rows = [
        ("End-of-life dates", eol["dated_at"], eol["is_stale"] and old),
        ("NVD", cves["covered_until"], cves["is_old"] and late),
        ("EPSS", file and file.published_at, epss["is_old"] and old),
    ]
    for row in vulns.data_status():
        rows.append((row["database"].label, row["source"].dated_at, row["is_old"] and old))
    result = [
        (tr(name), value(day), tr(warning or "")) if day else (tr(name), tr("Never imported"), "")
        for name, day, warning in rows
    ]
    if eol["failure"]:
        result.append((tr("End-of-life dates"), tr("The last import failed."), ""))
    if cves["covered_until"] and epss["is_cvss_partial"]:
        result.append(("NVD", tr("Not completely imported: some CVEs can be missing."), ""))
    return result


@dataclass
class Export:
    title: str
    about: list  # [[text, ...]]
    columns: list
    rows: object  # iterable of rows, ready to write
    filters: str  # for the audit log


LOCK = 37  # with the key of the account: no other lock has two numbers


def only_one(user):
    """In a transaction: a second export of the same account, meanwhile, is refused."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s, %s)", [LOCK, user.pk])
        if not cursor.fetchone()[0]:
            raise Refused("Your former export is still being written: wait for its end.")


def _sorted_text(sorting):
    return f"{tr(sorting.column.label)}, {tr(sorting.direction)}"


def _sorted_notes(sorting):
    if not sorting.unknown:
        return []
    return [
        f"Lines at the top because this value is not known: {sorting.unknown}.",
        sorting.column.unknown,
    ]


def prepare(table, params):
    """Raise Refused rather than ignore a filter: the list would have more than expected."""
    form = table.form(params)
    known = {"page", "select", *(["sort"] if table.is_sorted else [])}
    if other := sorted(set(params) - set(form.fields) - known):
        raise Refused(f"Nothing was exported: this page has no filter named {other[0][:50]}.")
    if not form.is_valid():
        raise Refused("Nothing was exported: the filter is not valid.")
    if table.needs_server and not form.cleaned_data.get("server"):
        raise Refused("Choose a server first.")
    if table.is_sorted:
        more = params if table.make is _servers else params.get("sort")
        rows, notes, sorting = table.make(form.cleaned_data, more)
        if sorting.is_wrong:
            raise Refused("Nothing was exported: this list cannot be sorted by this column.")
        notes = [*notes, *_sorted_notes(sorting)]
    else:
        (rows, notes), sorting = table.make(form.cleaned_data), None
    if number := getattr(form, "left_out", None):
        notes = [*notes, f"Decommissioned servers, not in this list: {number}."]
    chosen = _filters(table, form)
    with translation.override(settings.LANGUAGE_CODE):  # what is stored is in English
        stored = [f"{label}: {text}" for label, text in _filters(table, form)]
        if sorting and sorting.column:
            stored.append(f"Sorted by: {_sorted_text(sorting)}")
    about = [
        [tr("Exported list"), tr(table.title)],
        [tr("Made on (UTC)"), value(timezone.now())],
        *([tr("Chosen filter"), f"{label}: {text}"] for label, text in chosen or []),
        *([] if chosen else [[tr("Chosen filter"), tr(NONE)]]),
        *([[tr("Sorted by"), _sorted_text(sorting)]] if sorting and sorting.column else []),
        *([[tr("Servers"), tr(LIMITED)]] if scope.is_limited() else []),
        *([tr("Data"), *row] for row in _ages()),
        *([tr("Warning"), tr(note)] for note in notes),
    ]
    return Export(
        title=tr(table.title),
        about=[[part for part in row if part] for row in about],
        columns=[tr(name) for name in table.columns],
        rows=([value(cell) for cell in row] for row in rows),
        filters=", ".join(stored),
    )


TYPES = {
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "csv": "text/csv; charset=utf-8",
}


def write(found, name, file):
    """Return the number of rows."""
    if name == "xlsx":
        try:
            return workbook(file, found.title, found.columns, found.rows, tr("About"), found.about)
        except TooManyRows:
            raise Refused(
                "This list is too long for a spreadsheet: filter it, or choose CSV."
            ) from None
    number = 0

    def lines():
        nonlocal number
        yield from found.about
        yield []
        yield found.columns
        for row in found.rows:
            number += 1
            yield row

    for line in csv_lines(lines()):
        file.write(line.encode())
    return number
