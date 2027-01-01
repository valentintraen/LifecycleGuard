"""Pages shared by the applications: create, edit or delete an object, with its audit entry."""

from django.contrib import messages
from django.db.models import ProtectedError
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from .changes import delete, save_form

get_or_post = require_http_methods(["GET", "POST"])


def seen_number(request):
    """The number that a confirmation displayed, sent back by its form. None: nothing usable."""
    text = request.POST.get("seen", "")
    return int(text) if text.isdecimal() and len(text) < 20 else None


def edit(
    request,
    form_class,
    pk,
    cancel_url,
    save=save_form,
    article="a",
    template="pages/form.html",
    prefix="Edit",
):
    """Shared page to create (without pk) or edit an object, then go back to `cancel_url`."""
    model = form_class.Meta.model
    instance = get_object_or_404(model, pk=pk) if pk else None
    kind = model._meta.verbose_name
    title = f"{prefix} {instance}" if instance else f"Add {article} {kind}"
    form = form_class(request.POST or None, instance=instance)
    if form.is_valid():
        obj = save(request.user, form)
        messages.success(request, f"{kind[0].upper()}{kind[1:]} {obj} saved.")
        return redirect(cancel_url)
    return render(request, template, {"form": form, "title": title, "cancel_url": cancel_url})


def confirm_delete(request, obj, list_url, consequence, protected="", extra=None, remove=delete):
    kind, name, error = obj._meta.verbose_name, str(obj), None
    if request.method == "POST":
        try:
            remove(request.user, obj, extra)
        except ProtectedError:
            error = protected
        else:
            messages.success(request, f"{kind[0].upper()}{kind[1:]} {name} deleted.")
            return redirect(list_url)
    context = {"name": name, "consequence": consequence, "error": error, "list_url": list_url}
    return render(request, "pages/delete.html", context)
