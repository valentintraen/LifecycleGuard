"""Language of the interface: see "Languages" in docs/architecture.md.

The code, the database, the API and the messages sent are in English. A text of the application
is only translated when it is displayed, by `tr`: a page, a form or a message. What a person or a
server wrote never goes through it.
"""

import re
from functools import lru_cache, partial

from django import template
from django.conf import settings
from django.contrib.auth.signals import user_logged_in
from django.contrib.messages.storage.fallback import FallbackStorage
from django.dispatch import receiver
from django.shortcuts import redirect, resolve_url
from django.utils import translation
from django.utils.http import url_has_allowed_host_and_scheme
from django.utils.safestring import SafeData, SafeString
from django.views.decorators.http import require_POST

from accounts.access import public

from .sentences import SENTENCES

COOKIE = "language"
YEAR = 365 * 24 * 3600
LONGEST = 3000  # characters: no text of the application is as long
register = template.Library()

DELETED = re.compile(r"Deleted account no\. \d+")
_MONTH = re.compile(r"(\d\d )?([A-Z][a-z]{2,8})( \d{4})?")
_VALUE = re.compile(r"{(\*?)(\w+)}")


# A value never goes over the next sentence, which has its own translation.
_ONE_SENTENCE = r"(?:(?!\. [A-Z]).)+?"
_MOST = 4  # sentences that are written, and translated, as a single text


def _pattern(sentence):
    """Its fixed parts, which are quick to look for, and the expression that reads its values."""
    parts, last = [], 0
    for value in _VALUE.finditer(sentence):
        parts += [re.escape(sentence[last : value.start()]), f"(?P<{value[2]}>{_ONE_SENTENCE})"]
        last = value.end()
    fixed = [part for part in _VALUE.sub("\0", sentence).split("\0") if part]
    return fixed, re.compile("".join([*parts, re.escape(sentence[last:])]), re.DOTALL)


# The most precise ones first.
_PATTERNS = [
    (*_pattern(sentence), sentence)
    for sentence in sorted(SENTENCES, key=lambda text: -len(_VALUE.sub("", text)))
]


def _value(match, name):
    value = match[name[2]]
    return f"{colon(';')} ".join(map(_tr, value.split("; "))) if name[1] else value


def _translate(text):
    """None when nothing is known about this text."""
    if (found := translation.gettext(text)) != text:
        return found
    if (month := _MONTH.fullmatch(text)) and translation.gettext(month[2]) != month[2]:
        return f"{month[1] or ''}{translation.gettext(month[2])}{month[3] or ''}"
    for fixed, pattern, sentence in _PATTERNS:
        if all(part in text for part in fixed) and (match := pattern.fullmatch(text)):
            return _VALUE.sub(partial(_value, match), translation.gettext(sentence))
    return None


def _tr(text):
    if (found := _translate(text)) is not None:
        return found
    if text.endswith(":"):  # the label of a field: Django already wrote the space of the language
        label = text.rstrip(": \N{NO-BREAK SPACE}")
        return _tr(label) + text[len(label) :]
    if text.endswith(".") and (known := _translate(text[:-1])) is not None:
        return f"{known}."
    if (several := _several(text)) is not None:
        return several
    # Such as the name of a file, then its problem
    name, separator, reason = text.partition(": ")
    if separator and (known := _translate(reason)) is not None:
        return f"{_translate(name) or name}{colon()} {known}"
    return text


def _several(text):
    """Several sentences on one line, such as the message of a job. None if there is only one.

    The longest start that is known is translated first. What is not known stays as it is.
    """
    parts = re.split(r"(?<=[.;])(\s+)", text)
    if len(parts) == 1:
        return None
    done = []
    while parts:
        for size in range(min(2 * _MOST - 1, len(parts)), 1, -2):
            if (known := _translate("".join(parts[:size]))) is not None:
                break
        else:
            size, part = 1, parts[0]
            known = _tr(part[:-1]) + colon(";") if part.endswith(";") else _tr(part)
        done += [known, *parts[size : size + 1]]
        del parts[: size + 1]
    return "".join(done)


@lru_cache(maxsize=10_000)
def _cached(language, text):
    try:
        return _tr(text)
    except RecursionError:  # no text of the application: a value made to go deeper and deeper
        return text


@register.filter
def tr_names(names):
    """Names on one line. Only those that are wholly a text of the application are translated."""
    return ", ".join(translation.gettext(name) for name in names)


@register.filter
def person(name):
    """A name is never translated, except the number of a deleted account: see `privacy`."""
    return tr(name) if DELETED.fullmatch(str(name)) else name


@register.simple_tag
def colon(mark=":"):
    """French has a space before it."""
    return f"\N{NO-BREAK SPACE}{mark}" if translation.get_language() == "fr" else mark


@register.filter
def tr(text):
    """A text of the application, in the language of the page. In English if it is not known."""
    language = translation.get_language()
    text = "" if text is None else str(text)
    is_html = isinstance(text, SafeData)  # such as a help text of Django: it stays HTML
    if language in (None, settings.LANGUAGE_CODE) or not 0 < len(text) <= LONGEST:
        return text
    found = _cached(language, str.__str__(text) if is_html else text)
    return SafeString(found) if is_html else found


class MessageStorage(FallbackStorage):
    """The messages of the application, translated for the person who caused them."""

    def add(self, level, message, extra_tags=""):
        super().add(level, tr(message), extra_tags)


def _known(language):
    return language if language in dict(settings.LANGUAGES) else ""


def language_of(request):
    """Of the account, else of the browser that chose it on the login page, else English."""
    if request.path.startswith("/api/"):
        return settings.LANGUAGE_CODE
    chosen = _known(getattr(request.user, "language", ""))
    return chosen or _known(request.COOKIES.get(COOKIE, "")) or settings.LANGUAGE_CODE


class LanguageMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        with translation.override(language_of(request)):
            return self.get_response(request)


def languages(request):
    """Context processor: [(code, name, is current)].

    None on a page that answers a form: opening it again would lose what was typed, or a token
    that is displayed once. The page of the login has nothing to lose.
    """
    current = translation.get_language()
    is_kept = request.method == "POST" and request.path != resolve_url(settings.LOGIN_URL)
    names = [] if is_kept else settings.LANGUAGES
    return {
        "languages": [(code, name, code == current) for code, name in names],
        "language": current,
    }


@receiver(user_logged_in)
def keep_choice(sender, request, user, **kwargs):
    """The one made on the page of the login, when the account has none."""
    chosen = _known(request.COOKIES.get(COOKIE, "")) if request else ""
    if chosen and not user.language:
        user.language = chosen
        user.save(update_fields=["language"])


def back_to(request):
    """The page where a form of the header was used, never another site."""
    back = request.POST.get("next", "")
    if not url_has_allowed_host_and_scheme(back, allowed_hosts=None):
        back = "/"
    return redirect(back)


@public
@require_POST
def set_language(request):
    """One click in the header, then the same page. Kept in the account."""
    response = back_to(request)
    if language := _known(request.POST.get("language", "")):
        if request.user.is_authenticated:
            request.user.language = language
            request.user.save(update_fields=["language"])
        response.set_cookie(
            COOKIE, language, max_age=YEAR, secure=True, httponly=True, samesite="Lax"
        )
    return response
