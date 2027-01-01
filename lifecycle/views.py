from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import get_or_post
from catalog.models import Component
from jobs.models import Job
from jobs.services import enqueue_alone, worker_is_alive

from . import automatic, services
from .forms import ManualDateForm, MatchForm, ShowForm
from .models import ManualDate, Product, ProductMatch


def _text(request, name):
    """Without the character that PostgreSQL refuses."""
    return request.GET.get(name, "").replace("\0", "")


@requires(Role.ADMIN)
@require_safe
def eol_list(request):
    form = ShowForm(request.GET)
    form.is_valid()  # an invalid filter is ignored, and its error displayed
    show, waiting = form.cleaned_data.get("show"), services.waiting()
    source, labels = services.suggester(), dict(Product.objects.values_list("name", "label"))
    components = Component.objects.select_related("product_match__product")
    rows = []
    for component in components.prefetch_related("detectors"):
        match = getattr(component, "product_match", None)
        found = [] if match else services.suggestions(source, component)
        first = (
            {"name": found[0][0], "label": labels[found[0][0]], "reason": found[0][1]}
            if found
            else None
        )
        kind = "chosen" if match else "suggested" if first else "undecided"
        is_manual = bool(match and not match.is_automatic)
        kinds = {None, "", kind, "manual" if is_manual else kind}
        if component.pk in waiting:
            kinds.add("waiting")
        if show in kinds:
            row = {"component": component, "match": match, "suggestion": first}
            rows.append(row | {"is_manual": is_manual})
    context = {
        "form": form,
        "rows": rows,
        "can_select": any(row["suggestion"] or row["is_manual"] for row in rows),
        "data": services.data_status(),
        "worker_is_alive": worker_is_alive(),
    }
    return render(request, "lifecycle/eol_list.html", context)


@requires(Role.ADMIN)
@require_POST
def eol_import(request):
    if enqueue_alone(request.user, Job.Type.EOL_IMPORT):
        messages.success(request, "Import requested. Its result will be in the job runs.")
    else:
        messages.error(request, "An import is already queued or running.")
    return redirect("eol_list")


@requires(Role.ADMIN)
@require_POST
def eol_confirm(request):
    """Confirm several suggestions. Each value names the product that was displayed."""
    chosen = [value.partition(":") for value in request.POST.getlist("match")]
    products = Product.objects.in_bulk([name for _, _, name in chosen], field_name="name")
    confirmed = sum(
        services.decide(request.user, int(pk), products[name], only_if_undecided=True)
        for pk, _, name in chosen
        if pk.isdecimal() and name in products
    )
    if confirmed:
        messages.success(request, f"Products confirmed: {confirmed}.")
    if refused := len(chosen) - confirmed:
        messages.error(request, f"Not confirmed, because something changed meanwhile: {refused}.")
    if not chosen:
        messages.error(request, "Select at least one component.")
    return redirect("eol_list")


@requires(Role.ADMIN)
@require_POST
def eol_automatic(request):
    """Give up the choices of a person."""
    chosen = [int(pk) for pk in request.POST.getlist("manual") if pk.isdecimal() and len(pk) < 10]
    source = services.suggester()
    done = sum(automatic.choose(request.user, pk, source, is_forced=True) for pk in chosen)
    if done:
        messages.success(request, f"Components that follow the automatic choice again: {done}.")
    else:
        messages.error(request, "Select at least one component decided by a person.")
    return redirect("eol_list")


@requires(Role.ADMIN)
@get_or_post
def eol_match(request, pk):
    component = get_object_or_404(Component, pk=pk)
    match = ProductMatch.objects.filter(component=component).select_related("product").first()
    found = services.suggestions(services.suggester(), component)
    products = Product.objects.in_bulk([name for name, _ in found], field_name="name")
    # The product to display: asked for, else already chosen, else the first suggestion.
    shown = Product.objects.filter(name=_text(request, "product")).first()
    if shown is None:
        shown = match.product if match else products[found[0][0]] if found else None
    decision = MatchForm.AUTOMATIC
    if match and not match.is_automatic:
        decision = MatchForm.PRODUCT if match.product else MatchForm.NONE
    initial = {"decision": decision, "product": shown}
    initial["basis"] = match.basis if match and match.product == shown else "eol"
    form = MatchForm(request.POST or None, initial=initial)
    if form.is_valid():
        chosen = form.cleaned_data["decision"]
        if chosen == MatchForm.AUTOMATIC:
            source = services.suggester()
            automatic.choose(request.user, component.pk, source, is_forced=True)
            if not ProductMatch.objects.filter(component=component).exists():
                messages.warning(request, f"No product is certain for {component}: to decide.")
                return redirect("eol_list")
        else:
            product = form.cleaned_data["product"] if chosen == MatchForm.PRODUCT else None
            basis = form.cleaned_data["basis"] or "eol"
            services.decide(request.user, component.pk, product, basis)
        messages.success(request, f"Choice saved for {component}.")
        return redirect("eol_list")
    # The supports published for this product, in the order of time.
    published = [key for key in ("eoas", "eol", "eoes") if shown and key in (*shown.labels, "eol")]
    context = {
        "component": component,
        "match": match,
        "form": form,
        "suggestions": [(products[name], reason) for name, reason in found],
        "shown": shown,
        "is_chosen": bool(match and match.product == shown),
        "is_product_chosen": bool(match and match.product),
        "columns": [shown.labels.get(key) or "End of life" for key in published],
        "cycles": [
            {
                "cycle": cycle,
                "phases": [
                    (shown.labels.get(key) or "End of life", services.phases(shown, cycle).get(key))
                    for key in published
                ],
            }
            for cycle in (shown.cycles.all() if shown else [])
        ],
        "today": timezone.now().date(),
        "other_filters": ["product"],
        "data": services.data_status(),
    }
    return render(request, "lifecycle/eol_match.html", context)


@requires(Role.ADMIN)
@get_or_post
def eol_date_add(request, pk):
    component = get_object_or_404(Component, pk=pk)
    # "Change" of the page of the product: the form is filled with what is stored.
    stored = component.manual_dates.filter(version=_text(request, "version")).first()
    initial = {name: getattr(stored, name) for name in ManualDateForm.Meta.fields} if stored else {}
    form = ManualDateForm(request.POST or None, initial=initial)
    form.fields["version"].disabled = bool(stored)  # another one would be added beside it
    if form.is_valid():
        data = form.cleaned_data
        services.enter_date(request.user, component, **data)
        messages.success(request, f"Version saved: {component} {data['version']}.")
        return redirect("eol_match", pk)
    context = {"component": component, "form": form, "other_filters": ["version"]}
    return render(request, "lifecycle/eol_date.html", context)


@requires(Role.ADMIN)
@require_POST
def eol_date_delete(request, pk):
    manual = get_object_or_404(ManualDate.objects.select_related("component"), pk=pk)
    component = manual.component_id
    services.remove_date(request.user, manual)
    messages.success(request, f"Version removed: {manual}.")
    return redirect("eol_match", component)
