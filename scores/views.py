from django.contrib import messages
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from jobs.models import Job
from jobs.services import enqueue_alone, worker_is_alive

from . import services


@requires(Role.ADMIN)
@require_safe
def score_data(request):
    context = {"scores": services.data_status(), "worker_is_alive": worker_is_alive()}
    return render(request, "scores/score_data.html", context)


@requires(Role.ADMIN)
@require_POST
def score_import(request):
    if enqueue_alone(request.user, Job.Type.EPSS_IMPORT):
        messages.success(request, "Import requested. Its result will be in the job runs.")
    else:
        messages.error(request, "An import is already queued or running.")
    return redirect("score_data")
