from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post
from jobs.services import worker_is_alive

from . import services
from .rules import FULL_SPACE


@requires(Role.ADMIN)
@require_safe
def nvd_data(request):
    context = {
        "data": services.data_status(),
        "counts": services.counts(),
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "nvd/nvd_data.html", context)


@requires(Role.ADMIN)
@get_or_post
def nvd_import(request):
    """Nothing is downloaded before this confirmation."""
    if request.method == "POST":
        if services.request_full(request.user):
            messages.success(request, "Complete import requested. Its progress is displayed here.")
        else:
            messages.error(request, "A complete import is already in progress.")
        return redirect("nvd_data")
    context = {"data": services.data_status(), "space": round(FULL_SPACE / 1e9)}
    return render(request, "nvd/nvd_import.html", context)
