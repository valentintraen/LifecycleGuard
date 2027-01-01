"""The page of a component, which another application can open already filled in."""

from django.contrib import messages
from django.shortcuts import redirect, render

from audit.changes import save_form

from . import services
from .forms import ComponentForm, TrialForm


def edit_component(request, instance, initial=None, done="component_list", saved=None):
    """`initial`: {"name", "detector", "server"} that fill in the page of a new component. Nothing
    is saved or run before the admin asks for it. `saved` is called with the component.
    """
    initial = initial or {}
    title = f"Edit {instance}" if instance else "Add a component"
    form = ComponentForm(request.POST or None, instance=instance, suggested=initial)
    action = request.POST.get("action")
    is_trial = action == "try"
    trial_form = TrialForm(
        request.POST if is_trial else None, initial={"server": initial.get("server")}
    )
    trial = preview = None
    if action == "add":
        form = form.with_another_detector()
    elif is_trial:
        form.is_valid()
        form.errors.pop("name", None)  # detectors can be tried before choosing a name
        if trial_form.is_valid() and form.detectors.is_valid():
            server = trial_form.cleaned_data["server"]
            detectors = form.entered_detectors()
            trial = services.try_detectors(request.user, server, detectors)
            preview = services.preview(
                form.instance, detectors, server, trial, form.cleaned_data.get("contains") or ()
            )
    elif form.is_valid():
        component = save_form(request.user, form)
        if saved:
            saved(component)
        messages.success(request, f"Component {component} saved.")
        return redirect(done)
    context = {"form": form, "title": title, "trial_form": trial_form, "trial": trial}
    context["cancel_url"] = done
    context["preview"] = preview
    return render(request, "catalog/component_form.html", context)
