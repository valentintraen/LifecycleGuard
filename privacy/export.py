"""What the application knows about an account, for the person who asks for it (SEC-11)."""

from datetime import UTC, datetime

from api.models import Token
from audit.models import AuditEntry
from exemptions.models import Exemption
from inventory.models import Server
from jobs.models import Job
from lifecycle.models import ManualDate

from .services import KIND, LIMITED, MENTION, mentions


def _date(value):
    if isinstance(value, datetime):
        return value.astimezone(UTC).isoformat(timespec="seconds")
    return value and value.isoformat()


def _entry(entry):
    return {
        "date": _date(entry.created_at),
        "author": entry.author_name or None,
        "action": entry.action,
        "object_type": entry.object_type,
        "object": entry.object_name,
        "details": entry.details,
    }


def _about(entry, name):
    """A deleted tag limited other accounts too: they are not the ones of this person."""
    found = _entry(entry)
    if LIMITED in entry.details:
        found["details"] = entry.details | {LIMITED: MENTION.format(name)}
    return found


def content(account):
    """Neither its password, nor its hash, nor its sessions: the file says so.

    A former account can have had the same name: what has no link is only taken after the creation.
    """
    name, since = account.username, account.created_at
    log = AuditEntry.objects.order_by("pk")
    about = log.filter(object_type=KIND, object_name=name) | mentions(name).order_by("pk")
    about = about.filter(created_at__gte=since)
    marks = Exemption.objects.filter(author=account).select_related("component").order_by("pk")
    jobs = Job.objects.filter(requested_by=account).select_related("server").order_by("pk")
    tokens = Token.objects.filter(created_by=name, created_at__gte=since).order_by("pk")
    dates = ManualDate.objects.filter(author=name, entered_at__gte=since)
    return {
        "account": {
            "username": name,
            "role": account.role,
            "is_active": account.is_active,
            "language": account.language or None,
            "tags": sorted(account.tags.values_list("name", flat=True)),
            "created_at": _date(since),
            "last_login": _date(account.last_login),
            "must_change_password": account.must_change_password,
            "failed_logins": account.failed_logins,
            "locked_until": _date(account.locked_until),
        },
        "not_included": ["hash of the password", "sessions"],
        "actions": [_entry(entry) for entry in log.filter(author=account).iterator()],
        "actions_on_the_account": [
            _about(entry, name) for entry in about.exclude(author=account).iterator()
        ],
        "marks": [
            {
                "date": _date(mark.created_at),
                "cve": mark.cve,
                "component": mark.component.name,
                "version": mark.version,
                "reason": mark.reason,
                "closed_at": _date(mark.closed_at),
                "closing_reason": mark.closing_reason or None,
            }
            for mark in marks
        ],
        "jobs": [
            {
                "date": _date(job.created_at),
                "type": job.type,
                "server": job.server and job.server.name,
                "status": job.status,
            }
            for job in jobs
        ],
        "api_tokens": [
            {
                "date": _date(token.created_at),
                "name": token.name,
                "last_day": _date(token.expires_on),
            }
            for token in tokens
        ],
        "servers_decommissioned": [
            {"date": _date(server.decommissioned_at), "server": server.name}
            for server in Server.objects.filter(decommissioned_by=account).order_by("pk")
        ],
        "dates_entered": [
            {
                "date": _date(row.entered_at),
                "component": row.component.name,
                "version": row.version,
                "origin": row.origin or None,
            }
            for row in dates.select_related("component")
        ],
    }
