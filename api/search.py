"""Where a CVE or a software is (API-5): the calculation of the pages, in another form.

What only a hidden server has gets the same answer as what nobody has. What is not known is always
written: an empty list alone never says that no server is concerned.
"""

import re
from collections import Counter
from functools import cached_property

from catalog.models import Component
from collect.models import Installation
from dashboards import advice
from dashboards import services as dashboards
from dashboards.advice import ONLY_FIXED, is_only_fixed
from dashboards.boards import Places
from dashboards.fleet import Fleet, is_searched, last_change_of_the_detection
from dashboards.rules import INACTIVE, is_version
from inventory.models import Server, in_service
from matching.index import is_linked
from nvd.feed import REJECTED
from nvd.models import Vulnerability
from nvd.services import exploited
from scores import services as scores

from .content import (
    date,
    decommissioned,
    end_of_life,
    installation,
    is_unimportant,
    priority_fields,
)

SIMPLE = re.compile(r"=?\s*\d+(\.\d+)*")


def _reasons(fleet, entry):
    """Why the CVEs of this version can be wrong, or not complete."""
    return [
        *entry.doubts,
        *([ONLY_FIXED] if is_only_fixed(entry) else []),
        *([] if fleet.components[entry.row.component_id].is_active else [INACTIVE]),
    ]


def not_checked(fleet, entries):
    """For which software CVEs may be missing, with every reason. One row for each software."""
    found = {}
    for entry in entries:
        if reasons := _reasons(fleet, entry):
            row = found.setdefault(entry.row.component_id, (set(), set(), set()))
            for known, new in zip(row, ([entry.row.version], entry.servers, reasons), strict=True):
                known.update(new)
    return sorted(
        (
            {
                "component": fleet.components[key].name,
                "component_id": key,
                "versions": len(versions),
                "servers": len(servers),
                "reasons": sorted(reasons),
            }
            for key, (versions, servers, reasons) in found.items()
        ),
        key=lambda row: row["component"].lower(),
    )


def _empty(fleet):
    """Servers where nothing was found, even if their collection succeeded: nothing was compared."""
    installed = Installation.objects.filter(ended_at=None).order_by()
    return len(fleet.servers.keys() - set(installed.values_list("server", flat=True).distinct()))


def _servers(fleet):
    """What the last collections do not say."""
    # Of the whole catalog: the change of one component would tell that a hidden server has it.
    last = last_change_of_the_detection()
    return {
        "old_servers": len(fleet.old_servers),
        "undetermined_servers": sum(bool(row.not_determined) for row in fleet.servers.values()),
        # Among them: nothing suggests this software there, but it was not verified.
        "set_aside_servers": sum(bool(row.aside) for row in fleet.servers.values()),
        "empty_servers": _empty(fleet),
        "outdated_servers": sum(
            row.last_success is not None and not is_searched(row.last_success, last)
            for row in fleet.servers.values()
        ),
    }


class CveContent:
    """Same rows as the page of a CVE. `is_decommissioned`: only on these servers."""

    def __init__(self, cve, is_decommissioned=False):
        self.cve, self.fleet = cve, Fleet(dashboards.selection(None, bool(is_decommissioned)))
        places = advice.places(self.fleet, cve)
        self.rows = [(server, item) for item in places for server in sorted(item.entry.servers)]
        # Those that the CVE concerns too: what is said about them can be wrong.
        self.not_checked = not_checked(self.fleet, self.fleet.compared)

    def about(self):
        published = Vulnerability.objects.filter(cve=self.cve).first()
        unknown = _servers(self.fleet)
        # Without its products, the NVD did not analyze it: no version could be compared with it.
        has_products = published is not None and is_linked(published)
        is_complete = has_products or bool(published) and published.status == REJECTED
        # Without any version, nothing was compared.
        is_complete = is_complete and bool(self.fleet.compared)
        is_complete = is_complete and not (self.not_checked or any(unknown.values()))
        gone, unsure = dashboards.decommissioned_with(self.cve)
        return {
            "cve": self.cve,
            "is_exploited": exploited([self.cve]).get(self.cve),
            **priority_fields(scores.priorities([self.cve])[self.cve]),
            # False: not in the data of the NVD that was imported, which says nothing more.
            "is_known": published is not None,
            "has_products": has_products,
            "is_rejected": bool(published) and published.status == REJECTED,
            "states": self.states,
            # They have it too, open or marked, and the numbers above do not have them.
            "decommissioned_servers": len(gone),
            "decommissioned_undetermined_servers": unsure,
            "is_complete": is_complete,
            "not_checked": self.not_checked,
            **unknown,
        }

    @property
    def states(self):
        """Number of servers in each state. The same one can be in several."""
        servers = {_state(item): set() for _, item in self.rows}
        for server, item in self.rows:
            servers[_state(item)].add(server)
        return {
            name: len(servers.get(name, ()))
            for name in ("open", "counted_apart", "not_concerned", "unimportant")
        }

    def results(self, page):
        servers = Server.objects.in_bulk({server for server, _ in page})
        marked = [(server, item) for server, item in page if item.mark]
        keys = advice.installations_of(
            {item.entry for _, item in marked}, {server for server, _ in marked}
        )
        unverified = advice.unverified(marked, keys)
        return [
            self._result(servers[server], item, (server, item) not in unverified)
            for server, item in page
            if server in servers
        ]

    def _result(self, server, item, is_verified):
        row, mark = item.entry.row, item.mark
        return {
            "server_id": server.pk,
            "server": server.name,
            **decommissioned(server),
            "component": self.fleet.components[row.component_id].name,
            "component_id": row.component_id,
            "version": row.version,
            "full_version": row.full_version,
            "origin": row.origin,
            "state": _state(item),
            "result": item.found.field,
            "is_unimportant_for_distribution": is_unimportant(item.found),
            # Null: not determined. It does not mean that there is no fix.
            "fixed_in": getattr(item.found.row, "fixed_version", "") or item.fixed or None,
            "reason": getattr(item.found.row, "reason", "") or None,
            "action": item.action,
            # Why this result can change: old data, a product to choose…
            "doubts": _reasons(self.fleet, item.entry),
            "decision": mark
            and {
                "reason": mark.reason,
                "author": mark.author_name,
                "date": date(mark.created_at),
                # False: this server has had the version since. Nobody looked at it.
                "is_verified": is_verified,
            },
            "is_old": server.pk in self.fleet.old_servers,
        }


def _state(item):
    if item.mark:
        return "not_concerned"
    if item.found.is_apart:
        return "counted_apart"
    return "unimportant" if item.found.field == "minor" else "open"


class SoftwareSearch:
    """Software of the visible servers, by name. One that nobody has is not listed."""

    def __init__(self, text="", is_decommissioned=False):
        wanted = Component.objects.filter(name__icontains=text.strip())
        self.wanted = {component.pk: component for component in wanted}
        names = {key: component.name for key, component in self.wanted.items()}
        servers = dashboards.selection(None, bool(is_decommissioned))
        self.fleet = Fleet(servers, list(names))
        self.undetermined = Counter(
            name for row in self.fleet.servers.values() for name in set(row.not_determined)
        )
        self.versions = {}
        for version in self.fleet.checked_versions:
            self.versions.setdefault(version.component.pk, []).append(version)
        # Without a version, but perhaps installed: the last collection could not tell.
        found = {
            key: name
            for key, name in names.items()
            if key in self.versions or self.undetermined[name]
        }
        self.rows = sorted(found.items(), key=lambda row: (row[1].lower(), row[0]))

    def about(self):
        unknown = _servers(self.fleet)
        # The other software that could not be determined is not asked for.
        unknown["undetermined_servers"] = sum(
            any(name in row.not_determined for _, name in self.rows)
            for row in self.fleet.servers.values()
        )
        unknown["set_aside_servers"] = sum(
            any(name in row.aside for _, name in self.rows) for row in self.fleet.servers.values()
        )
        # Without any result: perhaps nobody looks for it, because it is not in the catalog.
        is_active = all(self.wanted[key].is_active for key, _ in self.rows)
        is_complete = bool(self.rows) and is_active and not any(unknown.values())
        return {
            "is_complete": is_complete,
            "decommissioned_servers": len(dashboards.decommissioned_having(self.wanted)),
            "decommissioned_undetermined_servers": len(
                dashboards.decommissioned_unsure(self.wanted.values())
            ),
            **unknown,
        }

    def results(self, page):
        return [
            {
                "id": key,
                "name": name,
                # False: no longer searched for. Its versions can be old.
                "is_active": self.wanted[key].is_active,
                "servers": len({pk for row in self.versions.get(key, ()) for pk in row.servers}),
                "undetermined_servers": self.undetermined[name],
                "set_aside_servers": sum(name in row.aside for row in self.fleet.servers.values()),
                "versions": [self._version(row) for row in self.versions.get(key, ())],
            }
            for key, name in page
        ]

    def _version(self, version):
        is_checked = any(not entry.is_unchecked for entry in version.entries)
        is_complete = not (version.doubtful or version.only_fixed or version.old_servers)
        is_complete = is_complete and version.component.is_active and not version.apart
        return {
            "version": version.version,
            "servers": len(version.servers),
            "end_of_life": end_of_life(version.eol),
            # Null: not compared. Never 0 without a comparison.
            "open_cves": len(version.found) if is_checked else None,
            "cves_counted_apart": len(version.apart) if is_checked else None,
            "is_complete": is_checked and is_complete,
        }


class SoftwareServers:
    """Where a software is installed: same rows as the page of the places."""

    def __init__(self, component, version="", is_decommissioned=False):
        self.component, self.version = component, version
        self.servers = dashboards.selection(None, bool(is_decommissioned))
        self.fleet = Fleet(self.servers, [component.pk], version)

    @cached_property
    def installed(self):
        rows = Installation.objects.filter(component=self.component, ended_at=None)
        if self.servers is None:
            rows = in_service(rows, "server__")
        else:
            rows = rows.filter(server__in=self.servers)
        return rows.select_related("server", "component").order_by("server__name", "pk")

    @cached_property
    def rows(self):
        if not self.version:
            return self.installed
        found = self.installed.values_list("pk", "version")
        keys = [key for key, text in found if is_version(text, self.version)]
        return self.installed.filter(pk__in=keys)

    @cached_property
    def undetermined(self):
        """Never collected, or the last collection could not tell."""
        return dashboards.not_known(self.component, self.servers)

    @property
    def is_visible(self):
        """Else, it "does not exist": nothing says that a hidden server has it."""
        name, gone = self.component.name, dashboards.selection(None, True)
        return (
            self.installed.exists()
            or any(name in row.not_determined for row in self.fleet.servers.values())
            or bool(dashboards.decommissioned_having([self.component]))
            or any(name in row.not_determined for row in Fleet(gone).servers.values())
        )

    def about(self):
        old, imprecise = len(self.fleet.old_servers), len(self.fleet.imprecise)
        empty = _empty(self.fleet)
        is_found = not self.version or self.rows.exists()
        # `8.4-8.6` or `8.4+` can be a version, or a way to ask for several: nobody has it, or
        # the question was not understood. Only a simple number is certain.
        is_understood = is_found or bool(SIMPLE.fullmatch(self.version))
        return {
            "id": self.component.pk,
            "name": self.component.name,
            "is_active": self.component.is_active,
            "is_complete": self.component.is_active
            and is_understood
            and not (old or empty or imprecise or self.undetermined),
            "is_version_found": is_found,
            "decommissioned_servers": len(dashboards.decommissioned_having([self.component])),
            "decommissioned_undetermined_servers": len(
                dashboards.decommissioned_unsure([self.component])
            ),
            "old_servers": old,
            "empty_servers": empty,
            # Such as `latest`, or `8.4` when 8.4.21 is asked for.
            "imprecise_versions": imprecise,
            "undetermined": [
                {"server_id": server.pk, "server": server.name, "reason": why}
                | {"is_set_aside": why == dashboards.ASIDE}
                | decommissioned(server)
                for server, why in self.undetermined
            ],
        }

    def results(self, page):
        rows = Places(self.fleet).rows(page) if page else []
        return [
            {
                "server_id": item["row"].server_id,
                "server": item["row"].server.name,
                **decommissioned(item["row"].server),
                **installation(item["row"], item["eol"], item["last"]),
                "is_old": item["row"].server_id in self.fleet.old_servers,
            }
            for item in rows
        ]
