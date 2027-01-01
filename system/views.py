from django.conf import settings
from django.contrib import messages
from django.core.paginator import Paginator
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods, require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.changes import save_form
from jobs.models import Job, Schedule
from jobs.services import enqueue_alone, worker_is_alive

from . import backups, services
from .forms import BackupSettingsForm
from .models import Backup, BackupSettings
from .releases import REPOSITORY
from .rules import TONES


@requires(Role.ADMIN)
@require_safe
def system_state(request):
    return render(request, "system/system_state.html", {"areas": services.state()})


@requires(Role.ADMIN)
@require_safe
def backup_list(request):
    page = Paginator(Backup.objects.all(), 25).get_page(request.GET.get("page"))
    level, label, _, failed = backups.state()
    context = {
        "page": page,
        "rows": backups.add_losses(page),
        "tone": TONES[level],
        "label": label,
        "failed": failed,
        "settings": backups.backup_settings(),
        "blocked": backups.blocked(),
        "root": settings.BACKUP_DIR,
        "is_running": Job.objects.filter(type=Job.Type.BACKUP, status__in=Job.ACTIVE).exists(),
        "schedule": Schedule.objects.filter(type=Job.Type.BACKUP, is_enabled=True).first(),
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "system/backup_list.html", context)


@requires(Role.ADMIN)
@require_POST
def backup_run(request):
    if reason := backups.blocked():
        messages.error(request, reason)
    elif enqueue_alone(request.user, Job.Type.BACKUP):
        messages.success(request, "Backup requested. Its result will be in this page.")
    else:
        messages.error(request, "A backup is already queued or running.")
    return redirect("backup_list")


@requires(Role.ADMIN)
@require_safe
def former_backup_page(request):
    return redirect("backup_list")


@requires(Role.ADMIN)
@require_http_methods(["GET", "HEAD", "POST"])
def backup_settings(request):
    form = BackupSettingsForm(request.POST or None, instance=backups.backup_settings())
    if form.is_valid():
        save_form(request.user, form)
        # Looked at again by the worker, in the new folder.
        BackupSettings.objects.update(checked_at=None, problem="")
        messages.success(request, "Settings of the backups saved.")
        return redirect("backup_list")
    return render(request, "system/backup_settings.html", {"form": form})


@requires(Role.ADMIN)
@require_safe
def update_state(request):
    context = {
        "row": services.version_row(),
        "installed": backups.version(),
        "repository": REPOSITORY,
        "schedule": Schedule.objects.filter(type=Job.Type.VERSIONS, is_enabled=True).first(),
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "system/updates.html", context)
