"""The audit log in a file: what is stored, in English as in the database."""

import json
from datetime import UTC, date, datetime, time, timedelta
from itertools import chain

from config.files import csv_lines

from .models import AuditEntry

LAST = date(9999, 12, 30)
COLUMNS = ["Date (UTC)", "Author", "Action", "Object type", "Object", "Details"]


def entries(start, end):
    """Those of these days, the last one included. The oldest first."""
    end = min(end, LAST)  # there is no day after the last one of the calendar
    first, after = (datetime.combine(day, time(), UTC) for day in (start, end + timedelta(days=1)))
    return AuditEntry.objects.filter(created_at__gte=first, created_at__lt=after).order_by("pk")


def _date(entry):
    return entry.created_at.astimezone(UTC).isoformat(timespec="seconds")


def _values(entry):
    details = "\n".join(entry.detail_lines)
    kind, name = entry.object_type, entry.object_name
    return [_date(entry), entry.author_name, entry.action, kind, name, details]


def as_csv(rows):
    return csv_lines(chain([COLUMNS], map(_values, rows)))


def as_json(rows):
    """The exact values: a list, with an entry on each line."""
    yield "["
    separator = "\n"
    for entry in rows:
        fields = {
            "id": entry.pk,
            "date": _date(entry),
            "author": entry.author_name or None,
            "action": entry.action,
            "object_type": entry.object_type,
            "object": entry.object_name,
            "details": entry.details,
        }
        yield separator + json.dumps(fields, ensure_ascii=False)
        separator = ",\n"
    yield "\n]\n"


FORMATS = {
    "csv": (as_csv, "text/csv; charset=utf-8"),
    "json": (as_json, "application/json"),
}
