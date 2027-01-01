"""Light or dark: see "Theme" in docs/architecture.md."""

from django.views.decorators.http import require_POST

from accounts.access import public

from .language import YEAR, back_to

COOKIE = "theme"
# {choice: media of static/dark.css}. Without a choice, the system decides.
THEMES = {"light": "not all", "dark": "all"}
SYSTEM = "(prefers-color-scheme: dark)"


def theme_of(request):
    chosen = request.COOKIES.get(COOKIE, "")
    return chosen if chosen in THEMES else ""


def theme(request):
    """Context processor."""
    chosen = theme_of(request)
    return {"theme": chosen, "dark_media": THEMES.get(chosen, SYSTEM)}


@public
@require_POST
def set_theme(request):
    """One click in the header, then the same page. Kept in the browser, not in the account."""
    response = back_to(request)
    chosen = request.POST.get("theme", "")
    if chosen in THEMES:
        response.set_cookie(
            COOKIE, chosen, max_age=YEAR, secure=True, httponly=True, samesite="Lax"
        )
    return response
