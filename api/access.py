"""Access of the applications. A token is the only way in: the session of a browser is ignored."""

import logging
from datetime import timedelta
from functools import wraps

from django.db import DatabaseError
from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_exempt

from accounts import scope
from accounts.access import has_servers, public
from accounts.roles import role_allows

from .models import Token, digest

logger = logging.getLogger(__name__)
USED_EVERY = timedelta(minutes=1)


def error(status, text):
    response = JsonResponse({"error": text}, status=status)
    if status == 401:
        response["WWW-Authenticate"] = 'Bearer realm="LifecycleGuard"'
    return response


def token_of(request):
    """The valid token of a request, or None. Why it is refused is not told."""
    kind, _, value = request.headers.get("Authorization", "").partition(" ")
    if kind.lower() != "bearer" or not value.strip():
        return None
    token = Token.objects.filter(digest=digest(value.strip())).first()
    if token is None or not token.is_valid:
        return None
    now = timezone.now()
    if token.last_used_at is None or now - token.last_used_at > USED_EVERY:
        Token.objects.filter(pk=token.pk).update(last_used_at=now)
    return token


def _refusal(request, is_allowed, method, filters):
    """(token, None), or (None, the answer that refuses the request)."""
    token = token_of(request)
    if token is None:
        return None, error(401, "A valid token is required: Authorization: Bearer <token>.")
    if not is_allowed(token):
        return None, error(403, "This token does not have this right.")
    if request.method != method:
        response = error(405, f"Use {method}.")
        response["Allow"] = method
        return None, response
    if unknown := set(request.GET) - set(filters):
        return None, error(400, f"Unknown filter: {sorted(unknown)[0][:50]}.")
    for name, values in request.GET.lists():
        if len(values) > 1 or not values[0].strip():
            return None, error(400, f"This filter needs one value: {name}.")
    return token, None


def endpoint(role, method="GET", filters=()):
    """Declare a page of the API: its role, the only method and the only filters that it accepts.

    A filter that is not known is refused: ignored, it would give more than what was asked for.

    `public` only tells the middleware that no session is needed: the token is checked here. No
    cookie gives a right, so another site cannot use the browser of a person (CSRF).
    """

    def decorate(view):
        @wraps(view)
        def checked(request, *args, **kwargs):
            token, refused = _refusal(
                request, lambda token: role_allows(token.role, role), method, filters
            )
            if refused:
                return refused
            request.token = token
            with scope.limited_to(scope.tags_of(token)):
                if not has_servers():
                    return error(
                        403, "No server is visible for this token: an admin gives its tags."
                    )
                return view(request, *args, **kwargs)

        found = public(never_cache(csrf_exempt(checked)))
        found.api_role = role
        return found

    return decorate


def supervision(view):
    """Declare the page of the supervision tools. Their token opens nothing else.

    It runs without any visible server: nothing about them can be read, even by mistake.
    """

    @wraps(view)
    def checked(request):
        try:
            _, refused = _refusal(request, lambda token: token.is_supervision, "GET", ())
            if refused:
                return refused
            with scope.limited_to(()):
                return view(request)
        except DatabaseError:
            # The token cannot be checked, so the cause is only in the logs.
            logger.exception("The state cannot be read: database unavailable")
            return error(503, "The state cannot be read.")

    found = public(never_cache(csrf_exempt(checked)))
    found.api_role = Token.SUPERVISION
    return found
