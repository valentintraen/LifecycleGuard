"""Filters of an address that a page cannot apply: said on the page, never ignored in silence.

Their name is not known, or their value is not valid.
"""

import re

from django import template
from django.core.paginator import Page
from django.forms import BaseForm

from .language import tr
from .sorting import Sorting

register = template.Library()

# On any page with a list: its page number, and "Select all".
COMMON = {"page", "select"}
_NAME = re.compile(r"[\w.-]{1,30}", re.ASCII)
_MOST = 5  # names displayed


def _forms(context, query):
    """The forms of the page that received its address."""
    values = [*context.values(), *context.get("pages", {}).values()]
    return [value for value in values if isinstance(value, BaseForm) and value.data is query]


def known(context, query):
    """The fields of the filter forms of the page, the numbers of its lists, and what it declares.

    A view that reads another name puts it in `other_filters`.
    """
    names = COMMON | set(context.get("other_filters", ()))
    for form in _forms(context, query):
        names |= {form.add_prefix(name) for name in form.fields}
    for value in [*context.values(), *context.get("pages", {}).values()]:
        if isinstance(value, Sorting):
            names.add("sort")
        elif isinstance(value, Page) and hasattr(value, "name"):  # see collect/paging.py
            names.add(value.name)
    return names


@register.simple_tag(takes_context=True)
def unknown_filters(context):
    """Their names. One that is not a simple word is replaced: a link could write a text here."""
    query = context["request"].GET if "request" in context else {}
    unknown = [name for name in query if name not in known(context.flatten(), query)]
    shown = [name if _NAME.fullmatch(name) else "?" for name in unknown[:_MOST]]
    return ", ".join([*dict.fromkeys(shown), *(["…"] if len(unknown) > _MOST else [])])


@register.simple_tag(takes_context=True)
def wrong_filters(context):
    """The labels of those whose value is not valid, so not applied. The value is not repeated.

    A form names in `shows_nothing` the fields that display nothing then: the list is not wider.
    """
    query = context["request"].GET if "request" in context else {}
    return ", ".join(
        dict.fromkeys(
            str(tr(form[name].label))
            for form in _forms(context.flatten(), query)
            for name in form.fields
            if name in form.errors and name not in getattr(form, "shows_nothing", ())
        )
    )
