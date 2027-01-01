"""Which installations are compared with the NVD: those that no distribution maintains."""

from collections import namedtuple

from catalog.models import Component
from inventory.models import in_service
from lifecycle.models import ProductMatch
from lifecycle.services import is_system
from vulns.rules import key_of

from .versions import is_short, parse

SYSTEM = "This is the system: its packages are checked one by one."


def is_concerned(release, row):
    """A fix ported by a distribution does not change the version: the NVD would be wrong."""
    return row.provider != "distribution" and key_of(release, row)[0] is None


def is_supplier_uncertain(row):
    """EPEL, backports, unknown repository: a fix can be ported there too."""
    return row.origin in ("package", "command") and not row.provider


def version_of(row):
    """(version, is partial), or None when it is not a version."""
    try:
        parse(row.version)
    except ValueError:
        return None
    return row.version, row.origin == "docker" and is_short(row.version)


def systems(components):
    matches = ProductMatch.objects.filter(component__in=components).select_related("product")
    return {match.component_id for match in matches if is_system(match)}


# What `is_concerned` and `version_of` read.
_FIELDS = ["component_id", "origin", "provider", "repository", "name", "version", "full_version"]
_FIELDS += ["source_package", "source_version"]
Installed = namedtuple("Installed", _FIELDS)


def open_rows(components=None, is_in_service=False):
    """What is installed and concerned by the NVD, except the systems themselves.

    The same thing on many servers is only one row. The software of a decommissioned server is
    still compared, so that its CVEs can be read. `is_in_service`: without it.
    """
    # Through the relation: `collect` displays the results, and must not be imported here.
    rows = Component._meta.get_field("installations").related_model.objects.filter(ended_at=None)
    if components is not None:
        rows = rows.filter(component__in=components)
    if is_in_service:
        rows = in_service(rows, "server__")
    rows = rows.order_by("component_id").values_list("server__release", *_FIELDS).distinct()
    rows = [(release, Installed(*values)) for release, *values in rows]
    excluded = systems({row.component_id for _, row in rows})
    rows = [
        row
        for release, row in rows
        if row.component_id not in excluded and is_concerned(release, row)
    ]
    return list(dict.fromkeys(rows))


def versions_by_component(components=None):
    """{component key: {(version, is partial)}}"""
    found = {}
    for row in open_rows(components):
        if version := version_of(row):
            found.setdefault(row.component_id, set()).add(version)
    return found
