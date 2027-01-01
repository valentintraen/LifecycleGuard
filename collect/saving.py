"""Pages that create or edit a server, and can collect it at once."""

from dataclasses import asdict

from django.contrib import messages
from django.db import IntegrityError, transaction
from django.shortcuts import get_object_or_404, redirect, render

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post
from inventory import services
from inventory.forms import ServerForm
from inventory.models import Server
from inventory.reports import report
from jobs.models import Job
from jobs.services import enqueue

DRAFT = "server_test"
COLLECT = "collect"


@requires(Role.ADMIN)
@get_or_post
def server_create(request):
    action = request.POST.get("action")
    form = ServerForm(request.POST or None, is_collected=action == COLLECT)
    stored = request.session.pop(DRAFT, None) if request.method == "POST" else None
    draft = services.Draft(**stored) if stored else None
    if action in ("test", "approve"):
        draft = check_draft(request, form, draft, approve=action == "approve")
    elif form.is_valid():
        try:
            return create(request, form, draft)
        except IntegrityError:  # the same form was saved since it was checked
            form = ServerForm(request.POST, is_collected=action == COLLECT)
    if action not in ("test", "approve") and (server := form.find_same()):
        messages.warning(
            request,
            f"Server {server} already exists with this address, port and profile: nothing was "
            "saved, and no collection was requested.",
        )
        return redirect("server_detail", server.pk)
    if draft:
        request.session[DRAFT] = asdict(draft)
    context = {
        "form": form,
        "title": "Add a server",
        "cancel_url": "server_admin",
        "draft": draft,
    }
    return render(request, "inventory/server_create.html", context)


def create(request, form, draft):
    with transaction.atomic():
        server = services.create_server(request.user, form, draft)
        if form.is_collected:
            enqueue(request.user, Job.Type.COLLECT, [server])
    if form.is_collected:
        messages.success(request, f"Server {server} saved, collection requested.")
        tell_tags(request, form)
        return redirect("server_detail", server.pk)
    messages.success(request, f"Server {server} saved.")
    tell_tags(request, form)
    return redirect("server_admin")


def tell_tags(request, form):
    """The name of a server gives tags: a new name can take it out of what they limit."""
    server = form.instance
    if form.gained_tags:
        names = ", ".join(sorted(tag.name for tag in form.gained_tags))
        messages.success(request, f"{server} got these tags from its name: {names}.")
    if form.lost_tags:
        names = ", ".join(sorted(tag.name for tag in form.lost_tags))
        messages.warning(request, f"{server} lost these tags with its former name: {names}.")
        if uses := services.uses(form.lost_tags):
            messages.warning(request, f"These tags limit: {', '.join(uses)}.")


def check_draft(request, form, draft, approve):
    """Test the server described by the form, without saving it. Return the draft to keep."""
    form.is_valid()
    # The other fields can still be empty at this stage.
    for name in set(form.errors) - {"address", "port", "profile"}:
        del form.errors[name]
    if form.errors:
        return None
    data = form.cleaned_data
    address, port, name = data["address"], data["port"], data.get("name", "")
    if not draft or not draft.is_for(address, port):
        draft = services.Draft(address, port)
    if approve:
        expected = request.POST.get("fingerprint", "")
        if not services.approve_draft(request.user, draft, name, expected):
            messages.error(request, "Nothing was approved: the host key to approve has changed.")
            return draft if draft.connection_status else None
    services.test_draft(draft, data["profile"])
    report(request, name or address, draft.connection_status)
    return draft


@requires(Role.ADMIN)
@get_or_post
def server_edit(request, pk):
    server = get_object_or_404(Server, pk=pk)
    is_collected = request.POST.get("action") == COLLECT
    title = f"Edit {server}"  # before the form writes a refused name in the server
    form = ServerForm(request.POST or None, instance=server, is_collected=is_collected)
    if form.is_valid():
        if is_collected:
            return save_and_collect(request, form)
        messages.success(request, f"Server {services.save_server(request.user, form)} saved.")
        tell_tags(request, form)
        return redirect("server_admin")
    context = {"form": form, "title": title, "cancel_url": "server_admin"}
    return render(request, "inventory/server_form.html", context)


def save_and_collect(request, form):
    """A server has one active collection: say what the one that already exists will do."""
    with transaction.atomic():
        server = services.save_server(request.user, form)
        # Locked: the worker cannot start it between this answer and the end of the transaction.
        jobs = Job.objects.select_for_update().filter(server=server, type=Job.Type.COLLECT)
        active = jobs.filter(status__in=Job.ACTIVE).first()
        if not active:
            enqueue(request.user, Job.Type.COLLECT, [server])
    saved = f"Server {server} saved"
    if not active:
        messages.success(request, f"{saved}, collection requested.")
    elif active.status == Job.Status.QUEUED:
        messages.success(
            request, f"{saved}. A collection was already queued: it will use the new values."
        )
    elif {"address", "port", "profile"} & set(form.changed_data):
        messages.warning(
            request,
            f"{saved}. The collection that is running uses the former address or profile: its "
            "result will be dropped. Collect again when it ends.",
        )
    else:
        # A change saved earlier is not known here.
        messages.warning(
            request,
            f"{saved}. A collection is already running: no other one is requested. If the address, "
            "port or profile changed since it started, collect again when it ends.",
        )
    tell_tags(request, form)
    return redirect("server_detail", server.pk)
