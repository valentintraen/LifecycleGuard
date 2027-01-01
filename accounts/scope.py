"""Which servers the current request can see (ACC-1). The only place where it is decided.

Every table with a server is read through a manager made by `scoped`: a page cannot forget the
rule, and one that forgets to say who asks sees nothing. The worker and the commands see everything.
"""

from contextlib import contextmanager
from contextvars import ContextVar

from django.db import models
from django.db.models.expressions import Func

# Keys of the tags whose servers are visible. None: every server.
_tags = ContextVar("tags")
_outside = None  # what is visible outside a request


def close_by_default():
    """Called by the web server: its code that runs outside a request, such as a thread or a file
    sent after the page, sees nothing instead of everything.
    """
    global _outside
    _outside = frozenset()


@contextmanager
def limited_to(tags):
    token = _tags.set(None if tags is None else frozenset(tags))
    try:
        yield
    finally:
        _tags.reset(token)


def everything():
    """For what depends on every server, and is never displayed: each use is in a test."""
    return limited_to(None)


def enter(tags):
    """Until the end of the current `limited_to`."""
    _tags.set(None if tags is None else frozenset(tags))


def current():
    return _tags.get(_outside)


def is_limited():
    return current() is not None


def tags_of(holder):
    """The tags of an account or of a token, for `limited_to`."""
    if getattr(holder, "is_admin", False):
        return None
    through = holder._meta.model.tags.through
    field = holder._meta.model_name
    return set(through.objects.filter(**{field: holder}).values_list("tag", flat=True))


class _InScope(Func):
    """Read when the query runs, not when it is written: a form is written before any request."""

    output_field = models.BooleanField()
    everything = "TRUE"
    condition = ""

    def as_sql(self, compiler, connection, **extra):
        tags = current()
        if tags is None:
            return self.everything, []
        if not self.source_expressions:
            return "FALSE", []
        column, params = compiler.compile(self.source_expressions[0])
        return self.condition.format(column), [*params, sorted(tags)]


class _ServerInScope(_InScope):
    condition = (
        "{} IN (SELECT server_id FROM inventory_server_tags WHERE tag_id = ANY(%s::bigint[]))"
    )


class _TagInScope(_InScope):
    condition = "{} = ANY(%s::bigint[])"


class Unlimited(_InScope):
    """True when everything is visible."""


def scoped(server="pk", keeps_null=False, is_tag=False):
    """Manager of a table whose field `server` is a server. Django makes others from its class."""

    class Scoped(models.Manager):
        def get_queryset(self):
            kind = _TagInScope if is_tag else _ServerInScope
            visible = models.Q(kind(models.F(server)))
            if keeps_null:
                visible |= models.Q(**{f"{server}__isnull": True})
            return super().get_queryset().filter(visible)

    return Scoped()


def blind(holders):
    """The accounts, or the tokens, that see no server: no server has one of their tags."""
    return holders.exclude(pk__in=holders.filter(tags__servers__isnull=False).values("pk"))
