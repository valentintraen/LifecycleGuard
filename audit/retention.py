"""Deletion of the old entries of the audit log (SEC-10). Nothing is deleted at first."""

from datetime import UTC, datetime, time, timedelta

from django.db import connection, transaction
from django.utils import timezone

from .changes import save_form
from .log import record
from .models import MINIMUM, AuditEntry, Retention

EVERY = timedelta(days=1)
# The decisions about the CVEs: who marked them, why, and what ended the marks. See exemptions.
DECISIONS = "as not concerned"
# Taken first by those who change the retention and by the worker. Not a lock on the row: there is
# none at first, and two locks taken in another order would make one of them fail.
LOCK = 36


def limit(days, now):
    """The entries before it are too old. Whole days: a number stays right until midnight."""
    day = now.astimezone(UTC).date() - timedelta(days=days)
    return datetime.combine(day, time(), UTC)


def old_entries(days, now):
    if not days:
        return AuditEntry.objects.none()
    if days < MINIMUM:  # the form and the table refuse it too
        raise ValueError(days)
    old = AuditEntry.objects.filter(created_at__lt=limit(days, now))
    return old.exclude(action__contains=DECISIONS)


def current():
    return Retention.objects.first() or Retention()


@transaction.atomic
def save(author, form, seen):
    """Return the number of entries to delete when it is not the one that was seen, or None."""
    with connection.cursor() as cursor:  # a deletion that has started ends first
        cursor.execute("SELECT pg_advisory_xact_lock(%s, 0)", [LOCK])
    now, days = timezone.now(), form.cleaned_data["days"]
    number = old_entries(days, now).count()
    if number and number != seen:
        return number
    extra = {}
    if number:
        extra = {"entries to delete": number, "before": f"{limit(days, now):%Y-%m-%d}"}
    form.instance.checked_at = None  # the worker does it now, and not tomorrow
    save_form(author, form, extra=extra)
    return None


@transaction.atomic
def delete_old_entries():
    """Called often by the worker: it does something once a day."""
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_try_advisory_xact_lock(%s, 0)", [LOCK])
        if not cursor.fetchone()[0]:  # an admin is changing it, or another worker is here
            return
    now, stored = timezone.now(), Retention.objects.exclude(days=None).first()
    if stored is None or (stored.checked_at and stored.checked_at > now - EVERY):
        return
    number, _ = old_entries(stored.days, now).delete()
    stored.checked_at = now
    stored.save(update_fields=["checked_at"])
    if number:
        details = {"entries": number, "before": f"{limit(stored.days, now):%Y-%m-%d}"}
        record(None, "old entries of the audit log deleted", stored, details)
