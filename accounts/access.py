"""Access control. Every view declares who can open it; one that does not is refused."""

from django.apps import apps
from django.contrib.auth.views import redirect_to_login
from django.core.exceptions import ImproperlyConfigured, PermissionDenied
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache

from . import scope
from .roles import role_allows

PUBLIC = "public"


def public(view):
    view.required_role = PUBLIC
    return view


def requires(role, *, with_temporary_password=False):
    """The pages of the account itself are the only ones open with a temporary password. The other
    ones are about the servers: without any, their only content is to say so.
    """

    def decorate(view):
        view = never_cache(view)
        view.required_role = role
        view.with_temporary_password = with_temporary_password
        return view

    return decorate


class AccessMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        with scope.limited_to(()):  # nothing is visible until we know who asks
            return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        required = getattr(view, "required_role", None)
        if required is None:
            raise ImproperlyConfigured(f"{view.__module__}.{view.__name__} declares no role")
        if required == PUBLIC:
            return None
        if not request.user.is_authenticated:
            return redirect_to_login(request.get_full_path())
        if request.user.must_change_password and not view.with_temporary_password:
            return redirect("password_change")
        if not role_allows(request.user.role, required):
            raise PermissionDenied
        scope.enter(scope.tags_of(request.user))
        if view.with_temporary_password or has_servers():
            return None
        context = {"has_tags": bool(scope.current())}
        status = 200 if request.method in ("GET", "HEAD") else 403
        return never_cache(render)(request, "accounts/no_server.html", context, status=status)


def has_servers():
    """False: the pages would display zeros, that say nothing about the servers."""
    return not scope.is_limited() or apps.get_model("inventory", "Server").objects.exists()
