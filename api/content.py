"""What the API says: the same answers as the pages, with what is not known always written."""

from django.utils import timezone

from collect.models import Installation
from dashboards.advice import ONLY_FIXED, is_only_fixed
from dashboards.boards import Places
from dashboards.fleet import Fleet
from dashboards.rules import is_old
from dashboards.services import server_cves
from exemptions.rules import APART
from lifecycle import services as lifecycle
from lifecycle.state import State
from nvd import services as nvd
from scores import services as scores


def date(value):
    return value.isoformat() if value else None


CVE_STATES = {
    "found": "open",
    "apart": "counted_apart",
    "marked": "not_concerned",
    "minor": "unimportant",
}
OLD = "The server was not collected for more than 3 days: this version may have changed."
NOT_READ = "It changed while this answer was made: ask again."
STATES = {
    State.ENDED: "ended",
    State.ENDING: "ending",
    State.SUPPORTED: "supported",
    State.UNKNOWN: "unknown",
}


def servers(rows):
    """`rows`: servers with their tags already read."""
    states = Fleet([server.pk for server in rows]).servers
    return [_server(server, states.get(server.pk)) for server in rows]


def _server(server, state):
    return {
        "id": server.pk,
        "name": server.name,
        "address": server.address,
        "port": server.port,
        "tags": [tag.name for tag in server.tags.all()],
        "system": server.os or None,
        # "unknown" too when a component could not be determined, unless it is set aside.
        "state": STATES[state.state] if state else "unknown",
        "unknown_versions": state.unknown if state else 0,
        **_collection(server, state),
    }


def decommissioned(server):
    """In every row that names a server: never contacted, and counted nowhere."""
    return {
        "is_decommissioned": bool(server.decommissioned_at),
        "decommissioned_at": date(server.decommissioned_at),
        "decommissioned_by": server.decommissioned_by_name or None,
    }


def _collection(server, state):
    last = state and state.last_success
    return {
        "is_suspended": server.is_suspended,
        **decommissioned(server),
        "last_collection": date(last),
        # A suspended server too: its versions may have changed, even if nobody expects better.
        "is_old": is_old(last, timezone.now()),
        # Collected before the last change of the catalog: a new software was not looked for.
        "is_outdated": bool(state and state.is_outdated),
        "undetermined_components": sorted(state.not_determined) if state else [],
        # Among them: nothing suggests that they are there. They do not change `state`.
        "set_aside_components": sorted(state.aside) if state else [],
    }


def priority_fields(priority):
    return {
        "priority": f"P{priority.level}" if priority.level else None,
        # A CVE known to be exploited is P1 without any score.
        "is_scored": priority.epss is not None or priority.cvss is not None,
        "epss": priority.epss,
        "epss_percentile": priority.percentile,
        "cvss": priority.cvss,
        "cvss_version": priority.cvss_version or None,
        "is_score_unreadable": priority.is_unreadable,
    }


def end_of_life(eol):
    if eol is None:
        return {"state": "unknown", "reason": NOT_READ}
    source = eol.source
    return {
        "state": STATES[eol.state],
        "date": date(eol.date),
        "reason": eol.reason or None,
        "support": eol.support or None,
        "note": eol.note or None,
        # Where the date comes from: a product, a person, or the system for its packages.
        "product": source.product if source and not source.is_manual else None,
        "is_product_of_another_software": eol.is_borrowed,
        "entered_by": source.author if source and source.is_manual else None,
        "follows_system": eol.follows or None,
    }


def installation(row, eol, last):
    return {
        "component": row.component.name,
        "component_id": row.component_id,
        "version": row.version,
        "full_version": row.full_version,
        "origin": row.origin,
        "first_seen": date(row.first_seen),
        "last_seen": date(row.last_seen),
        "end_of_life": end_of_life(eol),
        # Not for a package that the distribution corrects, nor for borrowed dates.
        "last_version_of_the_cycle": (
            eol.latest or None if eol and last not in ("distribution", "borrowed") else None
        ),
        "is_last_of_its_cycle": {"yes": True, "no": False}.get(last),
    }


def data_status():
    """Age of the data behind the answers: without it, an old file would look like good news."""
    dates, epss, cves = lifecycle.data_status(), scores.data_status(), nvd.data_status()
    file = epss["file"]
    return {
        "end_of_life": {"dated_at": date(dates["dated_at"]), "is_old": dates["is_stale"]},
        "epss": {
            "dated_at": date(file and file.published_at),
            "is_old": file is None or epss["is_old"],
        },
        "nvd": {
            "dated_at": date(cves["covered_until"]),
            "is_old": cves["covered_until"] is None or cves["is_old"],
            "is_partial": epss["is_cvss_partial"],
        },
    }


def is_unimportant(found):
    """The opinion of the distribution, also when the CVE is open because it is exploited."""
    return found.field == "minor" or found.is_unimportant


class ServerContent:
    """The components of one server, and their CVEs."""

    def __init__(self, server):
        self.fleet = Fleet([server.pk])
        checked = self.fleet.checked  # the entries of the rows below have their CVEs
        rows = Installation.objects.filter(server=server, ended_at=None)
        rows = rows.select_related("component").order_by("component__name", "pk")
        self.rows = Places(self.fleet).rows(rows) if checked is not None else []
        self.cves = server_cves(self.fleet).get(server.pk)
        self.collection = _collection(server, self.fleet.servers.get(server.pk))

    @property
    def is_complete(self):
        # The rows were read after the fleet: a collection can have ended between the two.
        # And an application only reads this field: what is set aside was not verified.
        if self.collection["is_outdated"] or self.collection["set_aside_components"]:
            return False
        return bool(self.cves and self.cves.is_known and not self.not_checked())

    def components(self):
        return [self._component(**item) for item in self.rows]

    def _component(self, row, entry, eol, last):
        found = installation(row, eol, last)
        # Without any comparison, a number would be read as "0 CVE".
        is_checked = entry is not None and not entry.is_unchecked
        found["cves"] = {
            "is_complete": not self._missing(row, entry),
            "not_checked": self._missing(row, entry),
            "open": len(entry.found) if is_checked else None,
            "counted_apart": len(entry.apart) if is_checked else None,
            "not_concerned": len(entry.marked) if is_checked else None,
            "unimportant": len(entry.minor) if is_checked else None,
        }
        return found

    def listed_cves(self):
        """The open ones, those apart, those that a person marked, then the unimportant ones."""
        found = []
        for item in self.rows:
            row, entry = item["row"], item["entry"]
            for place, (name, state) in enumerate(CVE_STATES.items()):
                for cve, one in getattr(entry, name).items() if entry else ():
                    level, epss = one.priority.level, one.priority.epss
                    order = (place, not one.is_exploited, level or 9, -(epss or 0), cve)
                    fields = {
                        "cve": cve,
                        "component": row.component.name,
                        "version": row.version,
                        "state": state,
                        "result": one.field,
                        "is_unimportant_for_distribution": is_unimportant(one),
                        "is_exploited": one.is_exploited,
                        **priority_fields(one.priority),
                    }
                    found.append((order, fields))
        return [fields for _, fields in sorted(found, key=lambda pair: pair[0])]

    def _missing(self, row, entry):
        """Why some CVEs of a version may be missing."""
        if entry is None:
            return [NOT_READ]
        reasons = [*entry.reasons, *([ONLY_FIXED] if is_only_fixed(entry) else [])]
        reasons += [APART] if entry.apart else []  # an application that only reads `open`
        return [*reasons, *([OLD] if self.collection["is_old"] else [])]

    def not_checked(self):
        return [
            {
                "component": item["row"].component.name,
                "version": item["row"].version,
                "reasons": reasons,
            }
            for item in self.rows
            if (reasons := self._missing(item["row"], item["entry"]))
        ]


def job(row):
    return {
        "id": row.pk,
        "server_id": row.server_id,
        "status": row.status,
        "is_finished": not row.is_active,
        "requested_at": date(row.created_at),
        "started_at": date(row.started_at),
        "finished_at": date(row.finished_at),
        "message": row.message or None,
        "undetermined": row.unknown,
        # False: the server seemed to have a problem. Null: not known.
        "is_normal": row.is_normal,
    }
