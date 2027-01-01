from django.contrib import messages
from django.db.models.functions import Lower
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post
from catalog.models import Component
from jobs.services import worker_is_alive

from . import choices, failures, included, index
from .forms import DecisionForm, SearchForm
from .installed import SYSTEM, open_rows, systems
from .models import Failure


@requires(Role.ADMIN)
@require_safe
def nvdproduct_list(request):
    components = Component.objects.order_by(Lower("name")).prefetch_related(
        "nvd_decision__choices", "nvd_decision__refusals"
    )
    components = list(components)
    waiting, installed = choices.waiting(), {row.component_id for row in open_rows()}
    failed = set(Failure.objects.values_list("component", flat=True))
    excluded = systems([component.pk for component in components])
    rows = []
    for component in components:
        note, decision = "", choices.decision_of(component)
        is_manual = bool(decision) and (
            not decision.is_automatic
            or bool(decision.refusals.all())
            or any(not choice.is_automatic for choice in decision.choices.all())
        )
        if component.pk in excluded:
            note = SYSTEM
        elif component.pk not in installed:
            note = "Not needed now: not installed, or checked with the data of its distribution."
        rows.append(
            {
                "component": component,
                "decision": decision,
                "is_manual": is_manual,
                "waiting": waiting.get(component.pk, ""),
                "note": note,
                "error": failures.REASON if component.pk in failed else "",
            }
        )
    rows.sort(key=lambda row: (not row["waiting"], bool(row["note"])))
    context = {
        # A choice of a person that waits too is in both: it can be returned to automatic.
        "waiting": [row for row in rows if row["waiting"]],
        "manual": [row for row in rows if row["is_manual"]],
        "others": [row for row in rows if not row["waiting"] and not row["is_manual"]],
        "number": len(waiting),
        "is_listed": index.is_complete(),
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "matching/nvdproduct_list.html", context)


@requires(Role.ADMIN)
@require_POST
def nvdproduct_automatic(request):
    """Give up what a person decided for several components."""
    chosen = [
        int(pk) for pk in request.POST.getlist("component") if pk.isdecimal() and len(pk) < 10
    ]
    components = Component.objects.filter(pk__in=chosen, nvd_decision__isnull=False)
    components = list(components.values_list("pk", flat=True))
    for pk in components:
        choices.decide(request.user, pk, None)
    if components:
        messages.success(request, f"Components whose products are chosen again: {len(components)}.")
    else:
        messages.error(request, "Select at least one component decided by a person.")
    return redirect("nvdproduct_list")


@requires(Role.ADMIN)
@get_or_post
def nvdproduct_match(request, pk):
    components = Component.objects.prefetch_related("detectors", "nvd_decision__choices")
    component = get_object_or_404(components.select_related("product_match__product"), pk=pk)
    decision = choices.decision_of(component)
    initial, is_chosen = DecisionForm.PRODUCTS, []
    if decision:
        is_chosen = decision.choices.all()
        if not is_chosen and not decision.is_automatic:
            initial = DecisionForm.NONE
    saved = {(choice.vendor, choice.product) for choice in is_chosen}
    select = request.POST.get("select")
    if select:  # only the boxes change: nothing is checked nor saved
        form = DecisionForm(initial={"decision": request.POST.get("decision", initial)})
    else:
        form = DecisionForm(request.POST or None, initial={"decision": initial}, saved=saved)
    if form.is_valid():
        shown = choices.names_from(request.POST.getlist("shown")) or set()
        seen = set(request.POST.getlist("seen"))
        detectors, known = request.POST.get("detectors", ""), request.POST.get("known", "")
        known = int(known) if known.isdecimal() and len(known) < 10 else 0
        if not choices.decide(
            request.user, component.pk, form.names, shown, seen, detectors, known
        ):
            text = "Not saved: the products or the detectors changed meanwhile. Check them again."
            messages.error(request, text)
            return redirect("nvdproduct_match", component.pk)
        if form.names is None:
            messages.success(request, f"The products of {component} will be chosen again.")
        else:
            messages.success(request, f"Choice saved for {component}.")
        return redirect("nvdproduct_list")
    known = choices.last_name()  # before the products are read
    search = SearchForm(request.GET)
    search.is_valid()  # an invalid search finds nothing, and its error is displayed
    cut = {}
    rows = choices.candidates(component, search.cleaned_data.get("q", ""), cut)
    if request.method == "POST":
        selected = set(request.POST.getlist("product"))
        for row in rows:
            row.is_chosen = row.value in selected
            if select == "all" and not row.needs_own_decision:
                row.is_chosen = True
            elif select == "none":
                row.is_chosen = False
    context = {
        "component": component,
        "detectors": choices.signature(component),
        "known": known,
        "error": failures.REASON if Failure.objects.filter(component=component).exists() else "",
        "form": form,
        "search": search,
        "rows": rows,
        "cut": cut,
        "left_out": included.left_out(decision),
        "packages": choices.only_packages([decision] if decision else []).get(component.pk, ""),
        "shown": choices.MAX_FOUND,
        "can_select": any(row.is_chosen or not row.needs_own_decision for row in rows),
        "waiting": choices.waiting().get(component.pk, ""),
        "installed": sorted({row.version for row in open_rows([component.pk])}),
        "unlinked": index.unlinked(),
        "is_listed": index.is_complete(),
    }
    return render(request, "matching/nvdproduct_match.html", context)
