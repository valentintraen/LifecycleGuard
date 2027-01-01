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
def cve_data(request):
    context = {
        "rows": services.data_status(),
        "is_running": services.import_is_active(),
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "vulns/cve_data.html", context)


@requires(Role.ADMIN)
@require_POST
def cve_import(request):
    if enqueue_alone(request.user, Job.Type.CVE_IMPORT):
        messages.success(request, "Import requested. Its result will be in the job runs.")
    else:
        messages.error(request, "An import is already queued or running.")
    return redirect("cve_data")
