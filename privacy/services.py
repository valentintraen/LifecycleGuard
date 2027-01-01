"""Personal data (SEC-11): expired sessions, and the names of the deleted accounts.

A name is copied in several tables, so that an action stays readable once its account is deleted.
See docs/privacy.md, which lists them all.
"""

import re
from collections import Counter
from importlib import import_module

from django.conf import settings
from django.db import OperationalError, connection, transaction
from django.db.models import Count, F, OuterRef, Q, Subquery
from django.db.models.functions import Length, Substr

from accounts.models import User
from api.models import Token
from audit.log import record
from audit.models import AuditEntry
from exemptions.models import Exemption
from inventory.models import Server
from lifecycle.models import ManualDate

from .models import DeletedAccount

USERNAME = re.compile(User.username.field.validators[0].regex)
KIND = User._meta.verbose_name
UNDONE = "Undone by {}."  # see exemptions.services.undo
# The entry of a deleted tag lists the accounts that it limited: see accounts.services.limited_to.
LIMITED, MENTION = "it limited", "User {}"


def delete_expired_sessions():
    """Called often by the worker. Nobody can use them, but they stay in the base."""
    import_module(settings.SESSION_ENGINE).SessionStore.clear_expired()


def _before(rows, name, date):
    """An account of the same name can exist now: its own rows are later than its creation."""
    account = User.objects.filter(username=name).first()
    return rows.filter(**{f"{date}__lt": account.created_at}) if account else rows


def mentions(name):
    """The entries of the deleted tags that limited this account."""
    words = rf"(^|, ){re.escape(MENTION.format(name))}(, |$)"
    return AuditEntry.objects.filter(**{f"details__{LIMITED}__regex": words})


def _old_mentions(name):
    return _before(mentions(name), name, "created_at")


def _copies(name):
    """[(rows, field, new value)] of everything that has the name of a deleted account."""
    # With a link, `author`, the account still exists.
    actions = AuditEntry.objects.filter(author=None, author_name=name)
    about = AuditEntry.objects.filter(object_type=KIND, object_name=name)
    marks = Exemption.objects.filter(author=None, author_name=name)
    undone = Exemption.objects.filter(closing_reason=UNDONE.format(name))
    tokens = Token.objects.filter(created_by=name)
    dates = ManualDate.objects.filter(author=name)
    servers = Server.objects.filter(decommissioned_by=None, decommissioned_by_name=name)
    return [
        (_before(servers, name, "decommissioned_at"), "decommissioned_by_name", "{}"),
        (_before(actions, name, "created_at"), "author_name", "{}"),
        (_before(about, name, "created_at"), "object_name", "{}"),
        (_before(marks, name, "created_at"), "author_name", "{}"),
        (_before(undone, name, "closed_at"), "closing_reason", UNDONE),
        (_before(tokens, name, "created_at"), "created_by", "{}"),
        (_before(dates, name, "entered_at"), "author", "{}"),
    ]


def number_of_copies(name):
    return sum(rows.count() for rows, *_ in _copies(name)) + _old_mentions(name).count()


def _count(rows, name, date):
    """{name: number of rows}, with the rule of `_before`: one query, whatever the number."""
    same = User.objects.filter(username=OuterRef("copied_name")).values("created_at")
    rows = rows.order_by().annotate(copied_name=name, since=Subquery(same))
    rows = rows.filter(Q(since=None) | Q(**{f"{date}__lt": F("since")}))
    return dict(rows.values_list("copied_name").annotate(number=Count("pk")))


def deleted_names():
    """[(name, number of copies)] of the deleted accounts that are not anonymous yet."""
    start, end = UNDONE.split("{}")
    size = Length("closing_reason") - len(start) - len(end)
    undone = Exemption.objects.filter(closing_reason__startswith=start)
    away = Server.objects.filter(decommissioned_by=None).exclude(decommissioned_at=None)
    found = Counter()
    for rows, name, date in (
        (AuditEntry.objects.filter(author=None), F("author_name"), "created_at"),
        (AuditEntry.objects.filter(object_type=KIND), F("object_name"), "created_at"),
        (Exemption.objects.filter(author=None), F("author_name"), "created_at"),
        (undone, Substr("closing_reason", len(start) + 1, size), "closed_at"),
        (Token.objects, F("created_by"), "created_at"),
        (ManualDate.objects, F("author"), "entered_at"),
        (away, F("decommissioned_by_name"), "decommissioned_at"),
    ):
        found.update(_count(rows, name, date))
    accounts = dict(User.objects.values_list("username", "created_at"))
    lists = AuditEntry.objects.filter(details__has_key=LIMITED).order_by()
    first = MENTION.format("")
    for details, moment in lists.values_list("details", "created_at"):
        for item in set(str(details[LIMITED]).split(", ")):
            name = item.removeprefix(first)
            if item.startswith(first) and (name not in accounts or moment < accounts[name]):
                found[name] += 1
    # Neither the applications, `API: name`, nor the accounts that are already anonymous.
    return [(name, found[name]) for name in sorted(found) if USERNAME.fullmatch(name)]


# PostgreSQL cleans the tables by itself, and holds this lock meanwhile: often less than a second.
TRIES = 4


class Busy(Exception):
    """Somebody is writing: nothing was changed."""


def make_anonymous(author, name, seen):
    """Return its new name, or None when the number of copies is not the one that was seen."""
    for left in reversed(range(TRIES)):
        try:
            return _make_anonymous(author, name, seen)
        except OperationalError as error:  # the lock was not obtained
            if not left:
                raise Busy from error


@transaction.atomic
def _make_anonymous(author, name, seen):
    # Nobody writes meanwhile: a copy added now would keep the name.
    # The log is last, as in the other actions. Those that do the contrary would wait for each
    # other: this one then gives up, before PostgreSQL chooses which one fails (after 1 second).
    tables = (Server, Exemption, Token, ManualDate, AuditEntry)
    tables = ", ".join(table._meta.db_table for table in tables)
    with connection.cursor() as cursor:
        cursor.execute("SET LOCAL lock_timeout = '500ms'")
        cursor.execute(f"LOCK TABLE {tables} IN SHARE ROW EXCLUSIVE MODE")
    number = number_of_copies(name)
    if not number or number != seen:
        return None
    deleted = DeletedAccount.objects.create()
    for rows, field, text in _copies(name):
        rows.update(**{field: text.format(deleted)})
    old, new = MENTION.format(name), MENTION.format(deleted)
    for entry in _old_mentions(name):
        items = entry.details[LIMITED].split(", ")
        entry.details[LIMITED] = ", ".join(new if item == old else item for item in items)
        entry.save(update_fields=["details"])
    record(author, "deleted account made anonymous", deleted, {"entries": number})
    return str(deleted)
