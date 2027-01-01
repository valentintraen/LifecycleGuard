from django.contrib import messages
from django.http import Http404
from django.shortcuts import get_object_or_404, redirect, render

from accounts import scope
from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post

from . import services
from .forms import ReasonForm
from .models import Exemption


@requires(Role.MANAGER)
@get_or_post
def installation_mark(request, pk):
    """Confirm the CVEs selected in the list, with a reason."""
    rows = services.Installation.objects.filter(ended_at=None)
    row = get_object_or_404(rows.select_related("server", "component"), pk=pk)
    has_changed = False
    if request.method == "POST":
        form, cves = ReasonForm(request.POST), request.POST.getlist("cve")
        if form.is_valid():
            reason, seen = form.cleaned_data["reason"], request.POST.get("seen", "")
            selection, is_saved = services.mark(request.user, row, cves, reason, seen)
            if is_saved:
                messages.success(request, f"Marked as not concerned: {len(selection.found)}.")
                return redirect("installation_cves", pk)
            has_changed = not selection.refusal
        else:
            selection = services.select(row, cves)
    else:
        form, selection = ReasonForm(), services.select(row, request.GET.getlist("cve"))
    context = {"row": row, "form": form, "selection": selection, "has_changed": has_changed}
    context["other_filters"] = ["cve"]
    return render(request, "exemptions/mark.html", context)


@requires(Role.MANAGER)
@get_or_post
def exemption_undo(request, pk):
    mark = get_object_or_404(Exemption.objects.select_related("component"), pk=pk)
    # The page it comes from, or any server with this version.
    rows = services.covered_by(mark)
    if not rows and scope.is_limited():
        raise Http404
    asked = request.GET.get("installation", "")
    row = next((row for row in rows if str(row.pk) == asked), rows[0] if rows else None)
    back = ("installation_cves", row.pk) if row else ("server_list",)
    is_allowed = services.sees_all(mark.target, mark)
    if request.method == "POST":
        if not is_allowed:
            messages.error(request, services.HIDDEN_SERVERS)
        elif services.undo(request.user, pk):
            messages.success(request, f"{mark.cve} is open again.")
        else:
            messages.info(request, f"The mark of {mark.cve} was already closed.")
        return redirect(*back)
    context = {"mark": mark, "row": row, "rows": rows}
    context["other_filters"] = ["installation"]
    context["refusal"] = "" if is_allowed else services.HIDDEN_SERVERS
    return render(request, "exemptions/undo.html", context)
