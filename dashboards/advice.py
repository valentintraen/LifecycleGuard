"""What the page of a CVE says: where it is, what to do, and where nothing is known."""

from dataclasses import dataclass

from collect.models import Installation
from exemptions.services import verified_of
from matching.services import fixed_in

from .rules import action

ONLY_FIXED = "This database does not publish the CVEs without a fix."


@dataclass(eq=False)
class Place:
    """A version that a CVE concerns."""

    entry: object
    found: object
    mark: object  # a person decided that it is not concerned
    fixed: str = ""  # "": not determined

    @property
    def remark(self):
        """Why this "affected" may concern another product."""
        is_affected = self.entry.cves.is_nvd and self.found.field == "affected"
        return self.found.row.reason if is_affected else ""

    @property
    def action(self):
        result, row = self.entry.cves, self.found.row
        if result.is_nvd:
            reason = "" if self.found.field in ("affected", "author") else row.reason
            return action(self.found.field, self.fixed, reason, result.is_uncertain)
        opinion = self.found.is_unimportant
        return action(self.found.field, row.fixed_version, is_unimportant=opinion)


def places(fleet, cve):
    """[Place], those to act on first."""
    found = [Place(*item) for item in fleet.of_cve(cve)]
    from_nvd = [place for place in found if place.entry.cves.is_nvd]
    fixes = fixed_in([place.entry.row for place in from_nvd], cve) if from_nvd else []
    for place, fixed in zip(from_nvd, fixes, strict=True):
        place.fixed = fixed
    order = ["affected", "author", "fixed", "review", "unfixed", "undetermined", "minor"]

    def position(item):
        # Always the same order: an application reads one page after the other.
        row = item.entry.row
        shown = row.component_id, row.full_version, row.origin, row.name, min(item.entry.servers)
        return bool(item.mark), item.found.is_apart, order.index(item.found.field), *shown

    return sorted(found, key=position)


def grouped(found):
    """[(Place, number of servers)]: one row for what is displayed in the same way.

    The entries of the fleet are cut by the tags of the marks, even those of the other CVEs.
    """
    groups = {}
    for item in found:
        row, mark = item.entry.row, item.mark and item.mark.pk
        shown = (row.component_id, row.full_version, row.origin, row.name)
        key = (
            *shown,
            item.found.label,
            item.found.is_apart,
            item.action,
            item.remark,
            mark,
            tuple(item.entry.doubts),
        )
        groups.setdefault(key, []).append(item)
    return [(own[0], sum(len(item.entry.servers) for item in own)) for own in groups.values()]


def is_only_fixed(entry):
    return getattr(entry.cves, "only_fixed", False)


def not_known(fleet, found):
    """[(Entry, reasons)]: versions of the same components where the CVE cannot be excluded."""
    concerned = {item.entry for item in found}
    components = {item.entry.row.component_id for item in found}
    rows = []
    for entry in fleet.compared:
        if entry.row.component_id in components and entry not in concerned:
            why = [*entry.doubts, *([ONLY_FIXED] if is_only_fixed(entry) else [])]
            if why:
                rows.append((entry, why))
    return rows


def undetermined(fleet, found):
    """{server: names of the same components} that its last collection could not determine."""
    names = {fleet.components[item.entry.row.component_id].name for item in found}
    rows = {pk: names & set(row.undetermined) for pk, row in fleet.servers.items()}
    return {pk: sorted(own) for pk, own in rows.items() if own}


def aside(fleet, found):
    """fleet.Aside for the same components, or None: see collect.rules.is_aside."""
    return fleet.aside({fleet.components[item.entry.row.component_id].name for item in found})


def unverified(rows, keys):
    """Those of `rows`, [(server key, Place)], that nobody displayed before the decision (CVE-13).

    `keys`: see installations_of. A server that received the version later has the mark too.
    """
    seen = verified_of({item.mark.pk for _, item in rows if item.mark})
    return {
        (server, item)
        for server, item in rows
        if item.mark and (item.mark.pk, keys.get((server, item.entry))) not in seen
    }


def installations_of(entries, servers):
    """{(server, entry): key of the installation}, for the links."""
    names = ["component_id", "origin", "full_version"]
    by_values = {tuple(getattr(entry.row, name) for name in names): [] for entry in entries}
    for entry in entries:
        by_values[tuple(getattr(entry.row, name) for name in names)].append(entry)
    rows = Installation.objects.filter(
        ended_at=None,
        server__in=servers,
        component__in={entry.row.component_id for entry in entries},
    )
    return {
        (row.server_id, entry): row.pk
        for row in rows
        for entry in by_values.get(tuple(getattr(row, name) for name in names), [])
    }
