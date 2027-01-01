import json

from django.contrib import messages
from django.core.paginator import Paginator
from django.db import transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_safe

from accounts import scope
from accounts.access import requires
from accounts.roles import Role
from audit.changes import save_form
from audit.log import record
from audit.pages import get_or_post
from catalog.models import Component
from inventory.models import Server
from inventory.search import filtered_servers
from jobs.models import Job
from jobs.services import enqueue
from system import services as system
from system.rules import OK, worst

from . import content, search
from .access import endpoint, error, supervision
from .forms import SearchForm, TokenForm, TokenTagsForm
from .models import Token

PAGE = 100
CVES = 500
MAX_SERVERS = 1000
MAX_BODY = 100_000

# Pages of the interface


@requires(Role.ADMIN)
@require_safe
def token_list(request):
    blind = set(scope.blind(Token.objects.all()).values_list("pk", flat=True))
    context = {"tokens": Token.objects.prefetch_related("tags"), "blind": blind}
    return render(request, "api/token_list.html", context)


@requires(Role.ADMIN)
@get_or_post
def token_create(request):
    form = TokenForm(request.POST or None)
    if form.is_valid():
        secret = form.instance.renew()
        form.instance.created_by = request.user.get_username()
        token = save_form(request.user, form)
        # No redirect: the token exists only in this answer, which is never kept in a cache.
        return render(request, "api/token_created.html", {"token": token, "secret": secret})
    context = {"form": form, "title": "Add an API token", "cancel_url": "token_list"}
    return render(request, "pages/form.html", context)


@requires(Role.ADMIN)
@get_or_post
def token_edit(request, pk):
    tokens = Token.objects.exclude(role=Token.SUPERVISION)  # it has no tag
    token = get_object_or_404(tokens, pk=pk, revoked_at=None)
    form = TokenTagsForm(request.POST or None, instance=token)
    if request.method == "POST" and form.is_valid():
        save_form(request.user, form)
        messages.success(request, f"API token {token} saved.")
        return redirect("token_list")
    context = {
        "form": form,
        "title": f"Servers of the API token {token}",
        "cancel_url": "token_list",
    }
    return render(request, "pages/form.html", context)


@requires(Role.ADMIN)
@get_or_post
def token_revoke(request, pk):
    token = get_object_or_404(Token, pk=pk, revoked_at=None)
    if request.method == "POST":
        with transaction.atomic():
            if Token.objects.filter(pk=pk, revoked_at=None).update(revoked_at=timezone.now()):
                record(request.user, "API token revoked", token)
        messages.success(request, f"API token {token} revoked.")
        return redirect("token_list")
    return render(request, "api/token_revoke.html", {"token": token})


# API


def _wrong_filter(form):
    return error(400, f"This filter is not valid: {next(iter(form.errors))}.")


def _page(request, rows, size, **more):
    """`rows`: a list, or a query. A page that does not exist is an error, never an empty list."""
    pages, number = Paginator(rows, size), request.GET.get("page", "1")
    is_number = number.isascii() and number.isdecimal() and len(number) < 10
    if not is_number or not 1 <= int(number) <= pages.num_pages:
        return None, error(400, f"The pages go from 1 to {pages.num_pages}.")
    page = pages.page(int(number))
    return page, {"count": pages.count, "page": page.number, "pages": pages.num_pages, **more}


@supervision
def api_status(request):
    """Three words, and a code that every tool understands."""
    checks = system.checks()
    status = worst(checks.values())
    return JsonResponse({"status": status, "checks": checks}, status=200 if status == OK else 503)


@endpoint(Role.VIEWER, filters=["q", "tag", "status", "state", "seen", "page"])
def api_servers(request):
    form, rows = filtered_servers(request.GET)
    if form.errors:  # an ignored filter would give more servers than expected
        return _wrong_filter(form)
    page, answer = _page(request, rows, PAGE)
    if page is None:
        return answer
    answer["decommissioned_servers"] = form.left_out  # whatever the other filters
    return JsonResponse(answer | {"results": content.servers(list(page))})


@endpoint(Role.VIEWER)
def api_server(request, pk):
    server = Server.objects.filter(pk=pk).prefetch_related("tags").first()
    if server is None:
        return error(404, "This server does not exist.")
    return JsonResponse(content.servers([server])[0])


@endpoint(Role.VIEWER, filters=["page"])
def api_components(request, pk):
    server = Server.objects.filter(pk=pk).first()
    if server is None:
        return error(404, "This server does not exist.")
    found = content.ServerContent(server)
    page, answer = _page(
        request, found.components(), PAGE, **found.collection, data=content.data_status()
    )
    if page is None:
        return answer
    return JsonResponse(answer | {"results": list(page)})


@endpoint(Role.VIEWER, filters=["decommissioned", "page"])
def api_cve(request, cve):
    form = SearchForm(request.GET)
    if not form.is_valid():
        return _wrong_filter(form)
    found = search.CveContent(cve, form.cleaned_data["decommissioned"])
    page, answer = _page(request, found.rows, PAGE, **found.about(), data=content.data_status())
    if page is None:
        return answer
    return JsonResponse(answer | {"results": found.results(list(page))})


@endpoint(Role.VIEWER, filters=["q", "decommissioned", "page"])
def api_software(request):
    form = SearchForm(request.GET)
    if not form.is_valid():
        return _wrong_filter(form)
    found = search.SoftwareSearch(form.cleaned_data["q"], form.cleaned_data["decommissioned"])
    page, answer = _page(request, found.rows, PAGE, **found.about(), data=content.data_status())
    if page is None:
        return answer
    return JsonResponse(answer | {"results": found.results(list(page))})


@endpoint(Role.VIEWER, filters=["version", "decommissioned", "page"])
def api_software_servers(request, pk):
    form = SearchForm(request.GET)
    if not form.is_valid():
        return _wrong_filter(form)
    component = Component.objects.filter(pk=pk).first()
    chosen = form.cleaned_data["version"], form.cleaned_data["decommissioned"]
    found = component and search.SoftwareServers(component, *chosen)
    if not found or not found.is_visible:
        return error(404, "This software does not exist, or no visible server has it.")
    page, answer = _page(request, found.rows, PAGE, **found.about(), data=content.data_status())
    if page is None:
        return answer
    return JsonResponse(answer | {"results": found.results(list(page))})


@endpoint(Role.VIEWER, filters=["page"])
def api_cves(request, pk):
    server = Server.objects.filter(pk=pk).first()
    if server is None:
        return error(404, "This server does not exist.")
    found = content.ServerContent(server)
    more = {"is_complete": found.is_complete, "not_checked": found.not_checked()}
    more |= found.collection | {"data": content.data_status()}
    page, answer = _page(request, found.listed_cves(), CVES, **more)
    if page is None:
        return answer
    return JsonResponse(answer | {"results": list(page)})


@endpoint(Role.MANAGER, "POST")
def api_collections(request):
    """Request the collection of some servers. Those that cannot be collected are in the answer."""
    try:
        body = request.read(MAX_BODY + 1)
        data = json.loads(body) if len(body) <= MAX_BODY else None
        keys = data["servers"]
    except (ValueError, TypeError, KeyError, RecursionError):
        return error(400, 'Send a JSON document such as {"servers": [1, 2]}.')
    is_right = isinstance(keys, list) and all(type(one) is int and 0 < one < 2**63 for one in keys)
    if not is_right or not 0 < len(keys) <= MAX_SERVERS:
        return error(400, f'"servers" is a list of 1 to {MAX_SERVERS} numbers of servers.')
    known = Server.objects.in_bulk(keys)
    active = [server for server in known.values() if not server.why_not_contacted]
    with transaction.atomic():  # the worker takes them after the end: they are all in the answer
        created = enqueue(request.token, Job.Type.COLLECT, active)
        found = Job.objects.filter(type=Job.Type.COLLECT, server__in=active)
        jobs = list(found.filter(status__in=Job.ACTIVE))
    missing = [key for key in dict.fromkeys(keys) if key not in known]
    refused = [{"server_id": key, "reason": "It does not exist."} for key in missing]
    refused += [
        {"server_id": server.pk, "reason": f"It is {why}: it is not contacted."}
        for server in known.values()
        if (why := server.why_not_contacted)
    ]
    answer = {"requested": created, "jobs": [content.job(row) for row in jobs], "refused": refused}
    return JsonResponse(answer, status=202)


@endpoint(Role.VIEWER)
def api_job(request, pk):
    row = Job.objects.filter(pk=pk, type=Job.Type.COLLECT).first()
    if row is None:
        return error(404, "This collection does not exist.")
    return JsonResponse(content.job(row))


@endpoint(Role.VIEWER)
def api_unknown(request, rest):
    return error(404, "This address does not exist: see docs/api.md.")
