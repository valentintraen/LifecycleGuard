import re
import tempfile
from collections import Counter

from django.contrib import messages
from django.core.paginator import Paginator
from django.db import transaction
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.log import record
from config.sorting import Sorting
from inventory.models import Server, in_service
from lifecycle.services import data_status
from lifecycle.state import State
from nvd.models import REJECTED, Vulnerability
from nvd.services import exploited, waits_for_confirmation
from scores import services as scores
from scores.rules import EXPLANATION

from . import advice, boards, charts, columns, export, services, tables
from .advice import is_only_fixed
from .fleet import Fleet
from .forms import (
    CalendarFilterForm,
    ChangeFilterForm,
    CveFilterForm,
    EolFilterForm,
    HistoryForm,
    PinFilterForm,
    PlaceFilterForm,
    ServerBoardForm,
    VersionFilterForm,
    visible_components,
)
from .rules import CVE_TERMS, LATE, SEVERITIES, STATES, nvd_page, severity

LAST = 10


@requires(Role.VIEWER)
@require_safe
def home(request):
    fleet = Fleet()
    servers = fleet.servers.values()
    by_server = Counter(row.state for row in servers)
    by_version = Counter(row.eol.state for row in fleet.checked_versions)
    changes, cves = services.changes(fleet.now, LAST), services.cves(fleet)
    names = Server.objects.in_bulk()
    by_place = services.server_cves(fleet)
    (software_ranking, software_left), (server_ranking, servers_left) = boards.most_affected(
        fleet, names, by_place
    )
    found, cve_url = [row.found for row in cves], f"{reverse('cve_list')}?"
    context = {
        "waiting": services.waiting(request.user),
        "warnings": [row for more in services.WARNINGS for row in more(request.user)],
        "nvd_waits": waits_for_confirmation(request.user),
        "states": [
            (key, state, by_server[state], by_version[state]) for key, state in STATES.items()
        ],
        "servers": len(servers),
        "versions": len(fleet.checked_versions),
        "servers_by_state": charts.share(boards.by_state(by_server, reverse("server_list"))),
        "versions_by_state": charts.share(boards.by_state(by_version, reverse("software_list"))),
        "by_priority": charts.share(boards.by_priority(found, cve_url)),
        "by_severity": charts.share(boards.by_severity(found, cve_url)),
        "is_complete": bool(servers) and all(row.is_known for row in by_place.values()),
        "exploited_unknown": sum(row.found.is_exploited is None for row in cves),
        "urgent": sum(item.priority.is_urgent for item in found),
        "software_ranking": software_ranking,
        "server_ranking": server_ranking,
        "software_left": software_left,
        "servers_left": servers_left,
        "coming": boards.coming(fleet.versions, fleet.now.date()),
        "first_seen": boards.first_seen(cves, fleet.now),
        "apart": len(fleet.apart),
        "apart_servers": len(fleet.apart_servers),
        "split": services.split(cves),
        "worst": services.worst_servers(fleet, names, by_place, LAST),
        "missing": services.missing(fleet),
        "partly": sum(row.has_unknown for row in servers),
        "late": sum(row.is_late for row in servers),
        "decommissioned": Server.objects.exclude(decommissioned_at=None).count(),
        "priorities": services.levels(cves),
        "unchecked": sum(bool(row.doubtful) for row in fleet.checked_versions),
        "exploited": sum(bool(row.found.is_exploited) for row in cves),
        "is_only_fixed": any(is_only_fixed(entry) for entry in fleet.checked),
        "marked": len({cve for entry in fleet.checked for cve in entry.marked}),
        "cves_dated_at": fleet.dated_at,
        "new_cves": sum(row.is_new for row in cves),
        "changes": changes,
        "changes_total": services.count_changes(fleet.now),
        "data": data_status(),
        "scores": scores.data_status(),
    }
    return render(request, "dashboards/home.html", context)


@requires(Role.VIEWER)
@require_safe
def change_list(request):
    form = ChangeFilterForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    rows = tables.changes(form.cleaned_data).rows
    page = Paginator(rows, 50).get_page(request.GET.get("page"))
    return render(request, "dashboards/change_list.html", {"form": form, "page": page})


@requires(Role.VIEWER)
@require_safe
def software_list(request):
    form = VersionFilterForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    found = tables.software(form.cleaned_data, request.GET.get("sort"))
    page = Paginator(found.rows, 50).get_page(request.GET.get("page"))
    context = {"form": form, "page": page, "missing": services.missing(found.fleet)}
    context["sorting"] = found.sorting
    context |= {"data": data_status(), "scores": scores.data_status()}
    return render(request, "dashboards/software_list.html", context)


@requires(Role.VIEWER)
@require_safe
def software_detail(request, pk):
    component = get_object_or_404(visible_components(), pk=pk)
    fleet = Fleet(components=[pk])
    versions = fleet.checked_versions
    servers = Server.objects.in_bulk({server for server, _, _ in fleet.places})
    rows = [
        {
            "server": servers[server],
            "row": entry.row,
            "eol": eol,
            "entry": entry,
            "is_old": server in fleet.old_servers,
        }
        for server, entry, eol in fleet.places
        if server in servers
    ]
    rows.sort(key=lambda item: (item["server"].name.lower(), item["row"].full_version))
    not_known = services.not_known(component)
    context = {
        "not_known": [row for row in not_known if row[1] != services.ASIDE],
        "aside": [server for server, why in not_known if why == services.ASIDE],
        "component": component,
        "decommissioned": services.decommissioned_having([component]),
        "decommissioned_unsure": services.decommissioned_unsure([component]),
        "versions": versions,
        "cycles": boards.published_cycles(component, versions),
        "page": Paginator(rows, 50).get_page(request.GET.get("page")),
        "data": data_status(),
        "scores": scores.data_status(),
    }
    return render(request, "dashboards/software_detail.html", context)


@requires(Role.VIEWER)
@require_safe
def cve_list(request):
    form = CveFilterForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    filters = form.cleaned_data
    component = filters.get("component")
    found = tables.cves(filters, request.GET.get("sort"))
    sorting = found.sorting
    is_apart = filters.get("counted") == services.APART
    fleet, cves, names = found.fleet, found.rows, found.fleet.components
    page = Paginator(cves, 50).get_page(request.GET.get("page"))
    places = Server.objects.in_bulk({server for row in page for server in row.servers})
    for row in page:
        components = {(names[entry.row.component_id], entry.row.version) for entry in row.entries}
        row.components = sorted(components, key=lambda item: (item[0].name.lower(), item[1]))
        row.places = sorted(
            (places[server] for server in row.servers if server in places),
            key=lambda server: server.name.lower(),
        )
        row.severity = severity(row.found.priority.cvss)
        row.severity_label = SEVERITIES[row.severity][0] if row.severity in SEVERITIES else ""
    found = [row.found for row in cves]
    context = {
        "form": form,
        "page": page,
        "is_filtered": bool(form.changed_data),
        "by_priority": charts.share(boards.by_priority(found, _without(request, "priority"))),
        "by_severity": charts.share(boards.by_severity(found, _without(request, "severity"))),
        "first_seen": boards.first_seen(cves, fleet.now),
        "recent": sum(row.is_new for row in cves),
        "exploited": sum(bool(row.found.is_exploited) for row in cves),
        "gaps": services.gaps(fleet, component),
        "versions": services.installed_versions(component),
        "unimportant_unknown": services.unimportant_unknown(fleet),
        "not_known_here": sum(row.found.is_exploited is None for row in cves),
        "explanation": EXPLANATION,
        "is_apart": is_apart,
        "sorting": sorting,
        "apart": len(cves) if is_apart else services.apart_like(fleet, filters),
        "split": services.split_like(fleet, filters) if is_apart else services.split(cves),
        "apart_url": f"{_without(request, 'counted')}counted={services.APART}",
        "exploited_unknown": services.exploited_unknown(fleet) if filters.get("exploited") else 0,
        "scores": scores.data_status(),
    }
    return render(request, "dashboards/cve_list.html", context)


@requires(Role.VIEWER)
@require_safe
def cve_detail(request, cve):
    fleet = Fleet()
    places, names = advice.places(fleet, cve), fleet.components
    decommissioned, decommissioned_unsure = services.decommissioned_with(cve)
    grouped = advice.grouped(places)
    unknown, undetermined = advice.not_known(fleet, places), advice.undetermined(fleet, places)
    servers = Server.objects.in_bulk(
        {server for item in places for server in item.entry.servers}
        | {server for entry, _ in unknown for server in entry.servers}
        | undetermined.keys()
    )
    rows = [(servers[pk], item) for item in places for pk in item.entry.servers if pk in servers]
    page = Paginator(rows, 50).get_page(request.GET.get("page"))
    wanted = [*page, *((server, item) for server, item in rows if item.mark)]
    keys = advice.installations_of(
        {item.entry for _, item in wanted}, {server.pk for server, _ in wanted}
    )
    unverified = advice.unverified([(server.pk, item) for server, item in rows], keys)
    is_exploited = exploited([cve]).get(cve)
    published = Vulnerability.objects.filter(cve=cve).first()
    late = [pk for pk, row in fleet.servers.items() if row.is_late]
    priority = scores.priorities([cve])[cve]
    context = {
        "cve": cve,
        "cve_terms": CVE_TERMS,
        "nvd_page": nvd_page(cve),
        "published": published,
        # Some have many empty lines, where the source had a list.
        "description": re.sub(r"\s*\n\s*\n\s*", "\n\n", published.description) if published else "",
        "priority": priority,
        "severity": severity(priority.cvss),
        "is_exploited": is_exploited,
        "unverified": len(unverified),
        "places": [
            {"item": item, "component": names[item.entry.row.component_id], "servers": number}
            for item, number in grouped
        ],
        "concerned": len({server for server, _ in rows}),
        "to_treat": len(unverified) + sum(not item.mark for item, _ in grouped),
        "page": page,
        "rows": [
            {
                "server": server,
                "item": item,
                "component": names[item.entry.row.component_id],
                "installation": keys.get((server.pk, item.entry)),
                "is_old": server.pk in fleet.old_servers,
                "is_unverified": (server.pk, item) in unverified,
            }
            for server, item in page
        ],
        "unknown": [
            {
                "component": names[entry.row.component_id],
                "row": entry.row,
                "why": why,
                "servers": [servers[pk] for pk in entry.servers if pk in servers],
            }
            for entry, why in unknown
        ],
        "is_rejected": bool(published) and published.status == REJECTED,
        "undetermined_total": sum(bool(row.undetermined) for row in fleet.servers.values()),
        "undetermined": [(servers[pk], own) for pk, own in undetermined.items() if pk in servers],
        "aside": fleet.aside(),
        "aside_here": advice.aside(fleet, places),
        "unchecked": sum(any(entry.doubts for entry in row.entries) for row in fleet.versions),
        "late": len(late),
        "outdated": sum(row.is_outdated for row in fleet.servers.values()),
        "suspended": in_service(Server.objects).filter(is_suspended=True).count(),
        "decommissioned": decommissioned,
        "decommissioned_unsure": decommissioned_unsure,
        "scores": scores.data_status(),
    }
    return render(request, "dashboards/cve_detail.html", context)


@requires(Role.VIEWER)
@require_safe
def calendar(request):
    form = CalendarFilterForm(request.GET)
    form.is_valid()
    found = tables.calendar(form.cleaned_data)
    fleet, versions, lines = found.fleet, found.versions, found.rows
    period, today = found.period, found.today
    page = Paginator(lines, 50).get_page(request.GET.get("page"))
    context = {
        "form": form,
        "page": page,
        "period": period,
        "today": today,
        "lines": [
            {
                "label": line["label"],
                "url": reverse("software_detail", args=[line["component"].pk]),
                "spans": line["spans"],
            }
            for line in page
        ],
        "now": charts.percent(period.position(today)) if found.with_ended else "",
        "is_filtered": bool(form.changed_data),
        "later": sum(bool(row.eol.date and row.eol.date > period.end) for row in versions),
        "missing": services.missing(fleet),
        "ended": sum(row.eol.state == State.ENDED for row in versions),
        "unknown": sum(row.eol.state == State.UNKNOWN for row in versions),
        "data": data_status(),
    }
    return render(request, "dashboards/calendar.html", context)


@requires(Role.VIEWER)
@require_safe
def eol_board(request):
    form = EolFilterForm(request.GET)
    form.is_valid()
    filters = form.cleaned_data
    component = filters.get("component")
    found = tables.end_of_life(filters, request.GET.get("sort"))
    fleet, versions = found.fleet, found.rows
    query = request.GET.copy()
    for name in ("page", "state"):
        query.pop(name, None)
    numbers = Counter(row.eol.state for row in fleet.versions)
    parts = [
        charts.Part(part.label, part.value, part.tone, f"?{urlencode(query, state=key)}")
        for key, part in zip(STATES, boards.by_state(numbers, ""), strict=True)
    ]
    page = Paginator(versions, 50).get_page(request.GET.get("page"))
    servers = Server.objects.in_bulk({server for row in page for server in row.servers})
    rows = [
        {
            "version": row,
            "eol": row.eol,
            "last": boards.last_answer(row.version, row.eol, fleet.now, boards.provider_of(row)),
            "servers": sorted(
                (servers[pk] for pk in row.servers if pk in servers),
                key=lambda server: server.name.lower(),
            ),
        }
        for row in page
    ]
    context = {
        "form": form,
        "page": page,
        "rows": rows,
        "is_filtered": bool(form.changed_data),
        "by_state": charts.share(parts),
        "sorting": found.sorting,
        "coming": boards.coming(versions, fleet.now.date()),
        "versions": services.installed_versions(component),
        "cycles": boards.published_cycles(component, fleet.versions) if component else [],
        "missing": services.missing(fleet, component),
        "data": data_status(),
    }
    return render(request, "dashboards/eol_board.html", context)


def _without(request, name):
    """The address of the page with its other filters, ready for a new value of this one."""
    query = request.GET.copy()
    for key in ("page", name):
        query.pop(key, None)
    return f"?{query.urlencode()}{'&' if query else ''}"


def urlencode(query, **values):
    query = query.copy()
    for name, value in values.items():
        query[name] = value
    return query.urlencode()


@requires(Role.VIEWER)
@require_safe
def server_board(request):
    form = ServerBoardForm(request.GET)
    form.is_valid()
    server = form.cleaned_data.get("server")
    sort = request.GET.get("sort")
    context = {"form": form, "server": server}
    context["sorting"] = Sorting(columns.SERVER_SOFTWARE, sort)  # kept until a server is chosen
    if server:
        found = tables.server(form.cleaned_data, sort)
        fleet, cves = found.fleet, found.cves
        state = fleet.servers[server.pk]
        context |= {
            "state": state,
            "is_old": server.pk in fleet.old_servers,
            "rows": found.rows,
            "installed": state.states.total(),
            "sorting": found.sorting,
            "reading": found.reading,
            "by_state": charts.share(
                [
                    charts.Part(part.label, part.value, part.tone)
                    for part in boards.by_state(state.states, "")
                ]
            ),
            "by_priority": charts.share(boards.by_priority(cves.found.values())),
            "cves": cves,
            "data": data_status(),
            "scores": scores.data_status(),
        }
    return render(request, "dashboards/server_board.html", context)


@requires(Role.VIEWER)
@require_safe
def pin_board(request):
    form = PinFilterForm(request.GET)
    form.is_valid()
    server, found = form.cleaned_data.get("server"), tables.pins(form.cleaned_data)
    page = Paginator(found.rows, 50).get_page(request.GET.get("page"))
    page.object_list = boards.with_components(list(page.object_list))
    now = timezone.now()
    readings = found.readings
    context = {
        "form": form,
        "page": page,
        "server": server,
        "is_filtered": bool(form.changed_data),
        "reading": boards.reading_of(server) if server else None,
        "readings": readings,
        # No server of the selection was ever read: 0 pin would not be an answer.
        "is_unread": not page.paginator.count and not readings["read"] + readings["absent"],
        "unknown": readings["failed"] + readings["never"] + readings["old"],
        "limit": now - LATE,
        "failed": boards.readings_of(services.servers_of(form.cleaned_data))
        .filter(state="failed")
        .select_related("server")[:20],
    }
    return render(request, "dashboards/pin_board.html", context)


@requires(Role.VIEWER)
@require_safe
def place_board(request):
    form = PlaceFilterForm(request.GET)
    form.is_valid()
    filters = form.cleaned_data
    component = filters.get("component")
    selection = tables.places(filters, request.GET.get("sort"))
    fleet, is_removed = selection.fleet, selection.is_removed
    page = Paginator(selection.rows, 50).get_page(request.GET.get("page"))
    found = tables.describe_places(selection, list(page.object_list))
    context = {
        "form": form,
        "page": page,
        "rows": found,
        "is_removed": is_removed,
        "date_label": "Removed" if is_removed else "Detected",
        "sorting": selection.sorting,
        "is_filtered": bool(form.changed_data),
        "versions": services.installed_versions(component),
        "missing": services.missing(fleet, component),
        "old_servers": fleet.old_servers,
        "data": data_status(),
        "scores": scores.data_status(),
    }
    return render(request, "dashboards/place_board.html", context)


@requires(Role.VIEWER)
@require_safe
def history_board(request):
    form = HistoryForm(request.GET)
    form.is_valid()
    server = form.cleaned_data.get("server")
    context = {"form": form, "server": server}
    if server:
        found = tables.history(form.cleaned_data)
        rows, period = found.rows, found.period
        page = Paginator(rows, 50).get_page(request.GET.get("page"))
        recent = [row for row in rows if not row.ended_at or row.ended_at.date() >= period.start]
        context |= {
            "page": page,
            "rows": boards.former(list(page.object_list)),
            "period": period,
            "lines": boards.history(boards.former(recent), period, found.seen),
            "state": found.state,
            "is_old": found.is_old,
            "data": data_status(),
        }
    return render(request, "dashboards/history_board.html", context)


@requires(Role.VIEWER)
@require_POST
def dashboard_export(request, table):
    """The list of a page in a file, with the filters of its address."""
    chosen, name = export.TABLES.get(table), request.POST.get("format")
    if chosen is None:
        raise Http404
    back = f"{reverse(chosen.page)}?{request.GET.urlencode()}"
    file = tempfile.TemporaryFile()  # closed by the response
    try:
        if name not in export.TYPES:
            raise export.Refused("Nothing was exported: choose a format.")
        with transaction.atomic():
            export.only_one(request.user)
            # Written before it is sent: an error gives no file, rather than a part of the list.
            found = export.prepare(chosen, request.GET)
            number = export.write(found, name, file)
    except export.Refused as error:
        file.close()
        messages.error(request, str(error))
        return redirect(back)
    except BaseException:
        file.close()
        raise
    details = {"filters": found.filters or "none", "format": name, "rows": number}
    record(request.user, "list exported", None, details, name=chosen.title, kind="file")
    file.seek(0)
    filename = f"{table}_{timezone.now():%Y-%m-%d_%H%M}.{name}"
    response = FileResponse(file, as_attachment=True, filename=filename)
    response["Content-Type"] = export.TYPES[name]
    response["Cache-Control"] = "no-store"
    return response
