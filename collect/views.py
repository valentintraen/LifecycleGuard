from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models.functions import Lower
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post
from exemptions import services as exemptions
from exemptions.forms import ReasonForm
from inventory import search
from inventory.models import Server
from inventory.search import filtered_servers
from jobs.models import Job
from jobs.services import enqueue, worker_is_alive
from lifecycle import services as lifecycle
from matching import services as matching
from scores import services as scores
from vulns import services as vulns

from .closing import close, last_success, why_unknown
from .models import Installation
from .paging import section_pages


@requires(Role.VIEWER)
@require_safe
def server_detail(request, pk):
    server = get_object_or_404(Server.objects.select_related("profile"), pk=pk)
    installations = server.installations.select_related("component")
    current = installations.filter(ended_at=None).order_by(Lower("component__name"), "pk")
    ended = installations.exclude(ended_at=None).order_by("-ended_at", "-pk")
    collections = server.jobs.filter(type=Job.Type.COLLECT)
    current = list(current)
    states = lifecycle.states(current)
    found = vulns.summaries(server.release, current)
    found = matching.summaries(server.release, current, found)
    found = exemptions.summaries(server.release, current, found)
    counts = exemptions.counts(server.release, current, found)
    success = last_success(server)
    for row, state, cves, own in zip(current, states, found, counts, strict=True):
        row.eol, row.cves, row.priorities = state, cves, own
        row.why_unknown = why_unknown(row, success)
    context = {
        "server": server,
        "state": search.describe([pk]).get(pk),
        "current": current,
        "data": lifecycle.data_status(),
        "scores": scores.data_status(),
        "page": Paginator(ended, 50).get_page(request.GET.get("page")),
        "last_job": collections.first(),
        "worker_is_alive": worker_is_alive(),
        "last_success": success,
    }
    return render(request, "collect/server_detail.html", context)


@requires(Role.VIEWER)
@require_safe
def installation_cves(request, pk):
    rows = Installation.objects.filter(ended_at=None).select_related("server", "component")
    installation = get_object_or_404(rows, pk=pk)
    release = installation.server.release
    found, sections = vulns.findings_of(release, installation)
    [found] = matching.summaries(release, [installation], [found])
    if found.is_nvd:
        sections = matching.results_of(installation)
    [found] = exemptions.summaries(release, [installation], [found])
    context = {"row": installation, "cves": found, "sections": sections}
    context["scores"] = scores.data_status()
    context |= exemptions.details(release, installation, sections)
    if not found.is_checked:
        context["counts"] = []
    context["pages"] = pages = section_pages(request.GET, sections)
    if found.is_nvd:
        shown = [item for name, page in pages.items() if name != "closed" for item in page]
        matching.describe(installation, shown)
    return render(request, "collect/installation_cves.html", context)


@requires(Role.ADMIN)
@get_or_post
def installation_close(request, pk):
    row = get_object_or_404(Installation.objects.select_related("server", "component"), pk=pk)
    form = ReasonForm(request.POST or None)
    if form.is_valid() and close(request.user, pk, form.cleaned_data["reason"]):
        messages.success(request, f"Installation closed: {row}.")
        return redirect("server_detail", row.server_id)
    row.refresh_from_db()
    why = "" if row.server.decommissioned_at else why_unknown(row, last_success(row.server))
    context = {"row": row, "form": form, "why": why}
    return render(request, "collect/installation_close.html", context)


@requires(Role.MANAGER)
@require_POST
def server_collect(request, pk):
    server = get_object_or_404(Server, pk=pk)
    if why := server.why_not_contacted:
        messages.error(request, f"{server} is {why}: it is not contacted.")
    elif enqueue(request.user, Job.Type.COLLECT, [server]):
        messages.success(request, f"{server}: collection requested.")
    else:
        messages.error(request, f"A collection of {server} is already queued or running.")
    return redirect("server_detail", pk)


@requires(Role.MANAGER)
@require_POST
def collect_many(request):
    """Collect the servers selected in the list, or every server matching its filters."""
    if request.POST.get("action") == "all":
        form, servers = filtered_servers(request.GET)
        # An ignored filter would select more servers than expected, even one of a former version.
        if form.errors or set(request.GET) - set(form.fields) - {"page", "select", "sort"}:
            messages.error(request, "Nothing was requested: the filter is not valid.")
            return redirect("server_list")
    else:
        chosen = [int(pk) for pk in request.POST.getlist("server") if pk.isdecimal()]
        servers = Server.objects.filter(pk__in=chosen)
    servers = list(servers)
    if not servers:
        messages.error(request, "Select at least one server.")
        return redirect("server_list")
    active = [server for server in servers if not server.why_not_contacted]
    requested = enqueue(request.user, Job.Type.COLLECT, active)
    messages.success(request, f"Collections requested: {requested}.")
    if busy := len(active) - requested:
        messages.warning(request, f"Already queued or running: {busy}.")
    if others := len(servers) - len(active):
        messages.warning(request, f"Suspended or decommissioned, not contacted: {others}.")
    return redirect("job_list")
