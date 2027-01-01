"""End by hand of an installation that the collections cannot determine (COL-8).

An unknown result never closes anything. When a software was really removed, and its detector cannot
say it, only a person can. The next collection that finds it opens a new period, like for any other.
"""

from django.db import transaction
from django.utils import timezone

from audit.log import record
from inventory.models import Server
from jobs.models import Job

from .models import Installation


def last_success(server):
    return server.jobs.filter(type=Job.Type.COLLECT, status=Job.Status.DONE).first()


def why_unknown(row, collection):
    """What prevented this collection from seeing it, or "" if it can be known."""
    if row.ended_at or collection is None or row.last_seen >= collection.started_at:
        return ""  # the second case: another detector of the same component found this version
    for item in collection.unknown:
        # Older collections only wrote the name.
        if item.get("key", item["component"]) in (row.component_id, row.component.name):
            return item["reason"]
    return ""


def close(author, pk, reason):
    """Return False if a collection, or somebody else, answered meanwhile."""
    with transaction.atomic():
        rows = Installation.objects.select_related("component")
        server = Server.objects.filter(installations=pk).values_list("pk", flat=True).first()
        # The lock of the collections: see inventory.services.contact.
        server = Server.objects.select_for_update(of=["self"]).filter(pk=server).first()
        row = rows.filter(pk=pk).first()
        if not (
            server
            and row
            and not server.decommissioned_at
            and why_unknown(row, last_success(server))
        ):
            return False
        # Unsure: it did not disappear now, and nobody is told.
        row.ended_at, row.end_is_unsure, row.closing_reason = timezone.now(), True, reason
        row.save(update_fields=["ended_at", "end_is_unsure", "closing_reason"])
        details = {"server": server.name, "full version": row.full_version, "reason": reason}
        record(author, "installation closed", row, details)
    return True
