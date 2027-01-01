from django.contrib import messages
from django.core.paginator import Paginator
from django.db import IntegrityError
from django.db.models import Count, Q
from django.db.models.functions import Lower
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.debug import sensitive_post_parameters
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import confirm_delete, edit, get_or_post

from . import search, services
from .forms import BulkForm, SSHProfileForm, TagForm
from .models import Server, SSHProfile, Tag, in_service
from .reports import report
from .search import filtered_servers


@requires(Role.VIEWER)
@require_safe
def server_list(request):
    form, servers, sorting = search.sorted_servers(request.GET)
    page = Paginator(servers, 50).get_page(request.GET.get("page"))
    states = search.describe([server.pk for server in page])
    for server in page:
        server.state = states.get(server.pk)
    pending = (
        request.user.is_admin and in_service(Server.objects).exclude(pending_host_key="").count()
    )
    context = {"form": form, "page": page, "pending": pending, "sorting": sorting}
    context["can_select"] = not all(server.why_not_contacted for server in page)
    return render(request, "inventory/server_list.html", context)


@requires(Role.ADMIN)
@require_safe
def server_admin(request):
    """Add, edit and delete the servers. Their state is in `server_list`."""
    form, servers = filtered_servers(request.GET)
    page = Paginator(servers, 50).get_page(request.GET.get("page"))
    pending = in_service(Server.objects).exclude(pending_host_key="").count()
    context = {"form": form, "page": page, "pending": pending}
    return render(request, "inventory/server_admin.html", context)


@requires(Role.MANAGER)
@require_POST
def server_test(request, pk):
    server = get_object_or_404(Server.objects.select_related("profile"), pk=pk)
    # The list sends its own address, to come back to the same page and filters.
    back = request.POST.get("next", "")
    if not url_has_allowed_host_and_scheme(back, allowed_hosts=None):
        back = reverse("server_detail", args=[pk])
    if why := server.why_not_contacted:
        messages.error(request, f"{server} is {why}: it is not contacted.")
        return redirect(back)
    status = services.test_connection(request.user, server)
    if status is None:
        messages.error(request, f"{server} was modified during the test. Test it again.")
    else:
        report(request, server, status)
    return redirect(back)


@requires(Role.ADMIN)
@require_POST
def server_approve(request, pk):
    get_object_or_404(Server, pk=pk)
    if services.approve_host_key(request.user, pk, request.POST.get("fingerprint", "")):
        messages.success(request, "Host key approved. Test the connection again to log in.")
    else:
        messages.error(request, "Nothing was approved: the host key to approve has changed.")
    return redirect("server_detail", pk)


@requires(Role.ADMIN)
@get_or_post
def host_key_list(request):
    """Approve several host keys at once."""
    if request.method == "POST":
        # Each value names the key that was displayed: another one is never approved instead.
        chosen = [value.partition(":") for value in request.POST.getlist("key")]
        servers = Server.objects.in_bulk([int(pk) for pk, _, _ in chosen if pk.isdecimal()])
        results = [
            services.approve_host_key(request.user, int(pk), expected)
            for pk, _, expected in chosen
            if pk.isdecimal() and int(pk) in servers
        ]
        if approved := sum(results):
            messages.success(request, f"Host keys approved: {approved}.")
        if refused := len(chosen) - approved:
            messages.error(request, f"Not approved, because the key has changed: {refused}.")
        if not chosen:
            messages.error(request, "Select at least one server.")
        return redirect("host_key_list")
    servers = in_service(Server.objects).exclude(pending_host_key="").select_related("profile")
    can_select = not all(server.has_changed_key for server in servers)
    context = {"servers": servers, "can_select": can_select}
    return render(request, "inventory/host_key_list.html", context)


@requires(Role.ADMIN)
@get_or_post
def server_delete(request, pk):
    server = get_object_or_404(Server, pk=pk)
    return confirm_delete(
        request,
        server,
        "server_admin",
        "Its history is deleted too. This cannot be undone. To stop contacting the server but "
        "keep it, suspend or decommission it instead.",
        remove=services.delete_server,
    )


@requires(Role.ADMIN)
@get_or_post
def server_decommission(request, pk):
    server = get_object_or_404(Server, pk=pk)
    if request.method == "POST":
        if services.decommission(request.user, pk):
            messages.success(request, f"{server} is decommissioned: it is no longer contacted.")
        else:
            messages.info(request, f"{server} was already decommissioned.")
        return redirect("server_detail", pk)
    return render(request, "inventory/server_decommission.html", {"server": server})


@requires(Role.ADMIN)
@get_or_post
def server_return(request, pk):
    server = get_object_or_404(Server, pk=pk)
    if request.method == "POST":
        if services.return_to_service(request.user, pk):
            messages.success(request, f"{server} is in service again: collect it.")
        else:
            messages.info(request, f"{server} was already in service.")
        return redirect("server_detail", pk)
    return render(request, "inventory/server_return.html", {"server": server})


@requires(Role.ADMIN)
@get_or_post
def server_bulk(request):
    form = BulkForm(request.POST or None)
    if form.is_valid():
        lines = form.cleaned_data["servers"]
        try:
            services.add_servers(
                request.user, lines, form.cleaned_data["profile"], form.cleaned_data["tags"]
            )
        except IntegrityError:
            form.add_error("servers", "Nothing was saved: one of these names was just taken.")
        else:
            messages.success(request, f"{len(lines)} servers added.")
            return redirect("server_admin")
    context = {"form": form, "title": "Add several servers", "cancel_url": "server_admin"}
    return render(request, "pages/form.html", context)


@requires(Role.ADMIN)
@require_safe
def tag_list(request):
    tags = Tag.objects.annotate(
        server_count=Count("servers", filter=Q(servers__decommissioned_at=None))
    ).order_by(Lower("name"))
    return render(request, "inventory/tag_list.html", {"tags": tags})


@requires(Role.ADMIN)
@get_or_post
def tag_create(request):
    return _edit_tag(request, None)


@requires(Role.ADMIN)
@get_or_post
def tag_edit(request, pk):
    return _edit_tag(request, get_object_or_404(Tag, pk=pk))


def _edit_tag(request, tag):
    """An expression is saved the second time only, once its servers were displayed."""
    title = f"Edit {tag}" if tag else "Add a tag"  # before the form writes a refused name
    form = TagForm(request.POST or None, instance=tag)
    if form.is_valid() and form.is_checked:
        try:
            saved = services.save_tag(request.user, form)
        except services.WrongExpression:  # it worked a moment ago, when it was displayed
            form.add_error("expression", "Nothing was saved: it takes too much time. Try again.")
        else:
            messages.success(request, f"Tag {saved} saved.")
            return redirect("tag_list")
    context = {"form": form, "title": title, "cancel_url": "tag_list"}
    if form.is_valid():
        found, gained, lost = form.preview
        context |= {"is_preview": True, "found": found, "gained": gained, "lost": lost}
        context |= {"expression": form.cleaned_data["expression"], "uses": _uses(tag)}
    return render(request, "inventory/tag_form.html", context)


def _uses(tag):
    return services.uses([tag]) if tag else []


@requires(Role.ADMIN)
@get_or_post
def tag_delete(request, pk):
    tag = get_object_or_404(Tag, pk=pk)
    consequence, uses = "Its servers are kept, without this tag.", _uses(tag)
    if uses:
        consequence += (
            f" It limits: {', '.join(uses)}. They will no longer concern its servers, unless "
            "these have another of their tags."
        )
    # A comma in a name would look like another item: see privacy.services.mentions.
    names = [name.replace(", ", "; ") for name in uses]
    extra = {"it limited": ", ".join(names)} if uses else None
    return confirm_delete(
        request, tag, "tag_list", consequence, extra=extra, remove=services.delete_tag
    )


@requires(Role.ADMIN)
@require_safe
def profile_list(request):
    profiles = SSHProfile.objects.annotate(
        server_count=Count("servers", filter=Q(servers__decommissioned_at=None)),
        # They keep it from being deleted.
        decommissioned_count=Count("servers", filter=Q(servers__decommissioned_at__isnull=False)),
    )
    return render(request, "inventory/profile_list.html", {"profiles": profiles})


@requires(Role.ADMIN)
@sensitive_post_parameters()
@get_or_post
def profile_create(request):
    return edit(
        request, SSHProfileForm, None, "profile_list", save=services.save_profile, article="an"
    )


@requires(Role.ADMIN)
@sensitive_post_parameters()
@get_or_post
def profile_edit(request, pk):
    return edit(request, SSHProfileForm, pk, "profile_list", save=services.save_profile)


@requires(Role.ADMIN)
@get_or_post
def profile_delete(request, pk):
    profile = get_object_or_404(SSHProfile, pk=pk)
    return confirm_delete(
        request,
        profile,
        "profile_list",
        "Its secret is erased. This cannot be undone.",
        protected="This profile is used by at least one server: it cannot be deleted.",
    )
