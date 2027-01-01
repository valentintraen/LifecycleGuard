from django.contrib import messages
from django.core.paginator import Paginator
from django.db.models import Max
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post
from catalog.editing import edit_component
from inventory.models import Server, in_service
from jobs.models import Job
from jobs.services import enqueue, worker_is_alive

from . import services
from .forms import SuggestionFilterForm
from .models import Suggestion


def _numbers(texts):
    return {int(text) for text in texts if text.isdecimal() and len(text) < 10}


@requires(Role.ADMIN)
@require_safe
def suggestion_list(request):
    form = SuggestionFilterForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    filters, every = form.cleaned_data, services.suggestions()
    is_ignored = filters.get("state") == "ignored"
    rows = [row for row in every if bool(row.suggestion.ignored_at) == is_ignored]
    if text := (filters.get("q") or "").strip().lower():
        rows = [row for row in rows if text in row.suggestion.name.lower()]
    if kind := filters.get("kind"):
        rows = [row for row in rows if row.suggestion.kind == kind]
    active = Job.objects.filter(type=Job.Type.DISCOVER, status__in=Job.ACTIVE).count()
    context = {
        "form": form,
        "page": Paginator(rows, 50).get_page(request.GET.get("page")),
        "is_ignored": is_ignored,
        "ignored": sum(bool(row.suggestion.ignored_at) for row in every),
        "gaps": services.gaps(),
        "is_searched": services.is_searched(),
        "is_filtered": bool(text or kind),
        "active": active,
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "discovery/suggestion_list.html", context)


@requires(Role.ADMIN)
@get_or_post
def suggestion_servers(request):
    """Choose the servers that are asked. Nothing asks them without an admin."""
    servers = in_service(Server.objects).filter(is_suspended=False).prefetch_related("tags")
    if request.method == "POST":
        chosen = {
            int(pk) for pk in request.POST.getlist("server") if pk.isdecimal() and len(pk) < 10
        }
        found = list(servers.filter(pk__in=chosen))
        if not found:
            messages.error(request, "Select at least one server.")
            return redirect("suggestion_servers")
        requested = enqueue(request.user, Job.Type.DISCOVER, found)
        messages.success(request, f"Discoveries requested: {requested}.")
        if busy := len(found) - requested:
            messages.warning(request, f"Already queued or running: {busy}.")
        return redirect("suggestion_list")
    # The same date as the page of the suggestions: nothing read is not a date.
    servers = servers.annotate(read_at=Max("source_readings__read_at"))
    return render(request, "discovery/suggestion_servers.html", {"servers": servers})


@requires(Role.ADMIN)
@require_POST
def suggestion_ignore(request):
    keys = _numbers(request.POST.getlist("suggestion"))
    is_ignored = request.POST.get("action") != "undo"
    if number := services.ignore(request.user, keys, is_ignored):
        text = f"Suggestions ignored: {number}." if is_ignored else f"Suggested again: {number}."
        messages.success(request, text)
    else:
        messages.error(request, "Select at least one suggestion.")
    back = request.POST.get("next", "")
    if not url_has_allowed_host_and_scheme(back, allowed_hosts=None):
        back = reverse("suggestion_list")
    return redirect(back)


@requires(Role.ADMIN)
@get_or_post
def suggestion_declare(request, pk):
    """The page of a new component, filled in. It is saved, or tried, only when the admin asks."""
    suggestion = get_object_or_404(Suggestion, pk=pk)
    name, detector = services.declaration(suggestion)
    seen = in_service(suggestion.sightings.all(), "server__").filter(server__is_suspended=False)
    first = seen.order_by("server__name").first()
    initial = {"name": name, "detector": detector, "server": first and first.server_id}

    def declared(component):
        Suggestion.objects.filter(pk=suggestion.pk).update(component=component)

    return edit_component(request, None, initial, "suggestion_list", declared)
