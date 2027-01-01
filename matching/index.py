"""Which CVE names which product. Written with the CVEs, or built once from those already saved."""

from time import monotonic

from django.db import connection, transaction
from django.db.models import Exists, F, OuterRef, Q
from django.utils import timezone

from nvd.feed import REJECTED
from nvd.models import Vulnerability

from .models import Choice, Index, Listing, Name
from .rules import slug
from .verdict import names_of, packages_of

BATCH = 500


def add(rows):
    """List new and changed CVEs, in the transaction that saves them, one at a time."""
    if not rows:
        return
    Index.objects.get_or_create(pk=1)
    Index.objects.filter(pk=1).update(serial=F("serial") + 1)
    serial = Index.objects.values_list("serial", flat=True).get(pk=1)
    named, packages, unreadable = {}, {}, set()
    for row in rows:
        named[row.cve], is_complete = _names(row)
        packages[row.cve] = _packages(row)
        if not is_complete:
            unreadable.add(row.cve)
    keys = _keys({name for names in named.values() for name in names})
    # What is unreadable now keeps the names it had: they are the best that is known.
    former = Listing.objects.filter(cve__in=unreadable).values_list("cve", "names", "packages")
    former = {cve: (names, own) for cve, names, own in former}
    Listing.objects.bulk_create(
        [
            Listing(
                cve=row.cve,
                names=sorted(
                    {*former.get(row.cve, ([], []))[0], *(keys[n] for n in named[row.cve])}
                ),
                packages=sorted({*former.get(row.cve, ([], []))[1], *packages[row.cve]}),
                is_unlinked=row.status != REJECTED
                and row.cve not in unreadable
                and not named[row.cve],
                is_unreadable=row.cve in unreadable,
                serial=serial,
            )
            for row in rows
        ],
        update_conflicts=True,
        unique_fields=["cve"],
        update_fields=["names", "packages", "is_unlinked", "is_unreadable", "serial"],
    )


def is_linked(row):
    """Does this CVE name products, all readable? Else no version could be compared with it.

    An author can publish `n/a` as the product: a list alone does not say that there is a name.
    """
    names, is_complete = _names(row)
    return bool(names) and is_complete


def _names(row):
    """(names, are they all known?)"""
    if row.status == REJECTED:
        return set(), True
    if row.content is None:
        return set(), False
    try:
        return names_of(row.content)
    except (ValueError, KeyError, TypeError, AttributeError):
        return set(), False


def _packages(row):
    """What cannot be read is told by `_names`."""
    try:
        return set() if row.status == REJECTED else set(packages_of(row.content))
    except (ValueError, KeyError, TypeError, AttributeError):
        return set()


def _keys(names):
    """{(vendor, product): key}. The names are parameters: they are never part of the SQL."""
    names = sorted(names)
    known = _known(names)
    if missing := [name for name in names if name not in known]:
        now = timezone.now()
        Name.objects.bulk_create(
            [
                Name(vendor=vendor, product=product, slug=slug(product), created_at=now)
                for vendor, product in missing
            ]
        )
        known |= _known(missing)
    return known


def _known(names):
    if not names:
        return {}
    vendors, products = zip(*names, strict=True)
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT name.vendor, name.product, name.id FROM matching_name AS name "
            "JOIN unnest(%s::text[], %s::text[]) AS wanted (vendor, product) "
            "ON name.vendor = wanted.vendor AND name.product = wanted.product",
            [list(vendors), list(products)],
        )
        return {(vendor, product): key for vendor, product, key in cursor.fetchall()}


def is_complete():
    return Index.objects.filter(is_complete=True).exists()


def build(lock, seconds):
    """List the CVEs saved before this index existed. Return False if some are left.

    It downloads nothing, and continues later if it is stopped.
    """
    end, last = monotonic() + seconds, ""
    listed = Listing.objects.filter(cve=OuterRef("cve"))
    while True:
        if monotonic() > end:
            return False
        with transaction.atomic():
            lock()
            rows = Vulnerability.objects.filter(~Exists(listed), cve__gt=last).order_by("cve")
            rows = list(rows.only("cve", "status", "content")[:BATCH])
            add(rows)
            if not rows:
                Index.objects.update_or_create(pk=1, defaults={"is_complete": True})
                return True
        last = rows[-1].cve


def keys_of(choices):
    """Keys of the names of these choices."""
    found = set()
    for choice in choices:
        names = Name.objects.filter(vendor=choice.vendor)
        if choice.product:
            names = names.filter(product=choice.product)
        found.update(names.values_list("pk", flat=True))
    return sorted(found)


def named_by(names, packages):
    """The filter of Listing for the CVEs of these (vendor, product), or of these packages."""
    keys = keys_of([Choice(vendor=vendor, product=product) for vendor, product in names])
    return Q(names__overlap=keys) | Q(packages__overlap=sorted(packages))


def used(names):
    """The keys, among these ones, that a CVE still has. The old names are never deleted."""
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT wanted.id FROM unnest(%s::int[]) AS wanted (id) WHERE EXISTS "
            "(SELECT 1 FROM matching_listing WHERE names @> ARRAY[wanted.id])",
            [sorted(names)],
        )
        return {key for (key,) in cursor.fetchall()}


def unlinked():
    """Number of CVEs that name no product at all."""
    return Listing.objects.filter(is_unlinked=True).count()


def unreadable():
    """Number of CVEs whose products are not all known: any of them can concern any component."""
    return Listing.objects.filter(is_unreadable=True).count()
