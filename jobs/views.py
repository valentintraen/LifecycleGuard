from django.contrib import messages
from django.core.paginator import Paginator
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST, require_safe

from accounts import scope
from accounts.access import requires
from accounts.roles import Role
from audit.pages import edit, get_or_post

from . import schedules, services
from .forms import JobFilterForm, ScheduleForm
from .models import Job


def visible_jobs(user):
    return Job.objects.all() if user.is_admin else Job.objects.exclude(type__in=Job.ADMIN_ONLY)


@requires(Role.MANAGER)
@require_safe
def job_list(request):
    form = JobFilterForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    everything = visible_jobs(request.user)
    if scope.is_limited():  # the imports belong to the administration
        everything = everything.filter(type=Job.Type.COLLECT)
    jobs = everything.select_related("server", "requested_by")
    if status := form.cleaned_data.get("status"):
        jobs = jobs.filter(status=status)
    context = {
        "form": form,
        "page": Paginator(jobs, 50).get_page(request.GET.get("page")),
        "queued": everything.filter(status=Job.Status.QUEUED).count(),
        "running": everything.filter(status=Job.Status.RUNNING).count(),
        "worker_is_alive": services.worker_is_alive(),
    }
    return render(request, "jobs/job_list.html", context)


@requires(Role.MANAGER)
@require_POST
def job_restart(request, pk):
    """Add a new job like this one, which is kept as it is."""
    job = get_object_or_404(visible_jobs(request.user).select_related("server"), pk=pk)
    if job.server is None and scope.is_limited():
        raise Http404
    if job.server and (why := job.server.why_not_contacted):
        messages.error(request, f"{job.server} is {why}: it is not contacted.")
    elif (
        services.enqueue(request.user, job.type, [job.server], restarted=job)
        if job.server
        else services.enqueue_alone(request.user, job.type, restarted=job)
    ):
        messages.success(request, f"{job}: requested again.")
    else:
        messages.error(request, f"{job}: already queued or running.")
    return redirect("job_list")


@requires(Role.ADMIN)
@require_safe
def schedule_list(request):
    context = {"rows": schedules.rows(), "worker_is_alive": services.worker_is_alive()}
    return render(request, "jobs/schedule_list.html", context)


@requires(Role.ADMIN)
@get_or_post
def schedule_edit(request, pk):
    prefix = "Edit the schedule"  # its name is a text of the application, which is translated
    return edit(request, ScheduleForm, _schedule(pk).pk, "schedule_list", prefix=prefix)


@requires(Role.ADMIN)
@require_POST
def schedule_run(request, pk):
    schedule = _schedule(pk)
    if reason := schedules.TASKS[pk].blocked():
        messages.error(request, reason)
    elif (task := schedules.TASKS[pk]).servers and not task.servers(schedule):
        messages.error(request, f"{schedule}: no server to contact.")
    elif number := schedules.request(request.user, schedule):
        count = f" for {number} server{'s' if number > 1 else ''}" if task.servers else ""
        text = f"{schedule} requested{count}. The results will be in the job runs."
        messages.success(request, text)
    else:
        messages.error(request, f"{schedule}: already queued or running.")
    return redirect("schedule_list")


def _schedule(pk):
    if pk not in schedules.TASKS:
        raise Http404
    return schedules.get(pk)
