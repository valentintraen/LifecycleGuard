import re

from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.models import User
from accounts.roles import Role
from audit.log import record
from audit.pages import seen_number

from . import services
from .export import content


@requires(Role.ADMIN)
@require_POST
def user_export(request, pk):
    account = get_object_or_404(User, pk=pk)
    data = content(account)
    record(request.user, "data of the account exported", account)
    response = JsonResponse(data, json_dumps_params={"ensure_ascii": False, "indent": 2})
    name = re.sub(r"[^A-Za-z0-9._-]", "_", account.username)
    name = f"account_{name}_{timezone.now():%Y-%m-%d}.json"
    response["Content-Disposition"] = f'attachment; filename="{name}"'
    response["Cache-Control"] = "no-store"
    return response


@requires(Role.ADMIN)
@require_safe
def user_deleted_list(request):
    return render(request, "privacy/deleted_list.html", {"names": services.deleted_names()})


@requires(Role.ADMIN)
@require_POST
def user_anonymize(request):
    """The name is in the form, not in the address: an address stays in logs."""
    name, seen = request.POST.get("name", ""), seen_number(request)
    if not services.USERNAME.fullmatch(name):
        return redirect("user_deleted_list")
    try:
        done = seen and services.make_anonymous(request.user, name, seen)
    except services.Busy:
        done = None
        messages.error(request, "Nothing was changed: the application is being used. Try again.")
    if done:
        messages.success(request, f"The account is now anonymous: {done}.")
        return redirect("user_deleted_list")
    number = services.number_of_copies(name)
    if not number:
        messages.error(request, "Nothing has the name of this deleted account.")
        return redirect("user_deleted_list")
    context = {"name": name, "number": number, "is_reused": User.objects.filter(username=name)}
    return render(request, "privacy/anonymize.html", context)
