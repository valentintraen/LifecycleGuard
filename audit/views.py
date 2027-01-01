from django.contrib import messages
from django.core.paginator import Paginator
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_safe

from accounts.access import requires
from accounts.roles import Role
from config.files import download

from . import retention
from .export import FORMATS, entries
from .forms import DownloadForm, RetentionForm
from .log import record
from .models import AuditEntry
from .pages import get_or_post, seen_number


@requires(Role.ADMIN)
@require_safe
def audit_list(request):
    page = Paginator(AuditEntry.objects.all(), 50).get_page(request.GET.get("page"))
    context = {"page": page, "days": retention.current().days}
    return render(request, "audit/audit_list.html", context)


@requires(Role.ADMIN)
@get_or_post
def audit_download(request):
    form = DownloadForm(request.POST or None, initial=DownloadForm.first_values())
    if not form.is_valid():
        return render(request, "audit/download.html", {"form": form})
    start, end, name = (form.cleaned_data[field] for field in ("start", "end", "format"))
    # Fixed now: neither this download nor what follows is in the file, and the number is right.
    last = AuditEntry.objects.values_list("pk", flat=True).first() or 0
    rows = entries(start, end).filter(pk__lte=last)
    details = {"from": f"{start}", "to": f"{end}", "format": name, "entries": rows.count()}
    record(request.user, "audit log downloaded", None, details, name="Audit log", kind="file")
    write, content_type = FORMATS[name]
    return download(write(rows.iterator()), f"audit-log_{start}_{end}.{name}", content_type)


@requires(Role.ADMIN)
@get_or_post
def audit_retention(request):
    form = RetentionForm(request.POST or None, instance=retention.current())
    context = {"form": form}
    if form.is_valid():
        number = retention.save(request.user, form, seen_number(request))
        if number is None:
            messages.success(request, "Retention of the audit log saved.")
            return redirect("audit_list")
        days = form.cleaned_data["days"]
        before = retention.limit(days, timezone.now())
        context |= {"number": number, "days": days, "before": before}
        return render(request, "audit/retention_confirm.html", context)
    return render(request, "audit/retention.html", context)
