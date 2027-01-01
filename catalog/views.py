from django.shortcuts import get_object_or_404, render
from django.views.decorators.http import require_safe

from accounts.access import requires
from accounts.roles import Role
from audit.pages import confirm_delete, get_or_post

from .editing import edit_component
from .models import Component


@requires(Role.ADMIN)
@require_safe
def component_list(request):
    components = Component.objects.select_related("ignored_if_present").prefetch_related(
        "detectors"
    )
    return render(request, "catalog/component_list.html", {"components": components})


@requires(Role.ADMIN)
@get_or_post
def component_create(request):
    return edit_component(request, None)


@requires(Role.ADMIN)
@get_or_post
def component_edit(request, pk):
    return edit_component(request, get_object_or_404(Component, pk=pk))


@requires(Role.ADMIN)
@get_or_post
def component_delete(request, pk):
    component = get_object_or_404(Component, pk=pk)
    return confirm_delete(
        request,
        component,
        "component_list",
        'Its detectors, its history on every server and its marks "not concerned" are deleted too. '
        "To keep them, make it inactive instead.",
    )
