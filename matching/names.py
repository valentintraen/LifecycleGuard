"""Other names of the same products, found in the CVEs."""

from collections import Counter

from django.db.models import Q

from nvd.models import Vulnerability

from .choices import count_cves
from .models import Listing, Name
from .rules import (
    is_described_as,
    is_other_name,
    is_paid_edition,
    is_vendor_known,
    paid_edition_of,
    short_names,
    slug,
    without_edition,
    words,
)
from .verdict import author_names, described_by_nvd


def groups_of(keys):
    rows = Listing.objects.filter(names__overlap=list(keys))
    return [set(names) for names in rows.values_list("names", flat=True)]


def is_used(names):
    """Is there still a CVE with one of these names? The old names are never deleted."""
    keys = [name.pk for name in names]
    return Listing.objects.filter(names__overlap=keys).exists()


def _starts(pairs):
    """{(vendor, start of a slug)}"""
    found = set()
    for vendor, product in pairs:
        if product and is_vendor_known(vendor):
            starts = {slug(without_edition(product)), *short_names(vendor, product)}
            # `roundcube / webmail` is `roundcube / roundcube webmail` too.
            starts |= {slug(f"{vendor} {start}") for start in starts}
            found |= {(vendor, start) for start in starts if start}
    return found


def near(pairs):
    """Names of the same vendors that start alike: other spellings, and editions."""
    query = Q(pk=None)
    for vendor, start in _starts(pairs):
        query |= Q(vendor=vendor, slug__startswith=start)
    return Name.objects.filter(query)


def paid_editions(chosen):
    """[(name, name of the chosen product)]"""
    return paid_editions_of([chosen])[0]


def paid_editions_of(lists):
    """The same for several lists, read together."""
    pairs = [[(own.vendor, own.product) for own in chosen] for chosen in lists]
    by_vendor = {}
    for name in near(pair for one in pairs for pair in one).order_by("pk"):
        by_vendor.setdefault(name.vendor, []).append(name)
    result = []
    for chosen, own_pairs in zip(lists, pairs, strict=True):
        found, starts = {}, {}
        for vendor, start in _starts(own_pairs):
            starts.setdefault(vendor, []).append(start)
        names = [
            name
            for vendor, own_starts in starts.items()
            for name in by_vendor.get(vendor, ())
            if name.slug.startswith(tuple(own_starts))
        ]
        for name in sorted(names, key=lambda name: name.pk):
            for own in chosen:
                if is_paid_edition((own.vendor, own.product), (name.vendor, name.product)):
                    found.setdefault(name.pk, (name, own))
        result.append(list(found.values()))
    return result


def other_names(first):
    """([(name, name of the product already chosen)], the same for those that are not certain)"""
    found, doubts = _other_names(first)
    known = {name.pk for name in first}
    added = [name for name, _ in found]
    while added:
        # The vendor of a name that is certain can write it in several ways.
        known |= {name.pk for name in added}
        more = [
            (name, own)
            for name, own in _other_names(added)[0]
            if name.pk not in known
            and is_vendor_known(own.vendor)
            and words(name.vendor) == words(own.vendor)
        ]
        found += more
        added = [name for name, _ in more]
    return found, [(name, own) for name, own in doubts if name.pk not in known]


def described_as(chosen):
    """The same two lists, for the names that only the authors use: `nodejs / node`.

    Nothing in the words says that they are the same product, but what the NVD analyzed does.
    """
    return described_as_of([chosen])[0]


def described_as_of(lists):
    """The same for several lists, read together."""
    owners = {}  # {chosen key: positions of its lists}
    for position, chosen in enumerate(lists):
        for name in chosen:
            owners.setdefault(name.pk, set()).add(position)
    # For each list, {other key: number of CVEs that name it beside a chosen product}
    shared = [Counter() for _ in lists]
    own_keys = [{name.pk for name in chosen} for chosen in lists]
    for group in groups_of(owners) if owners else ():
        for position in set().union(*(owners.get(key, ()) for key in group)):
            shared[position].update(group - own_keys[position])
    keys = [{key for key, number in counts.items() if number >= 3} for counts in shared]
    # Quickly leave out what is mostly used for something else. A CVE with this name alone does not
    # count: the NVD often did not analyze it, and these are the ones to find.
    totals = count_cves(sorted(set().union(*keys)), beside_another=True)
    keys = [
        {key for key in own if 50 * counts[key] >= totals[key]}
        for own, counts in zip(keys, shared, strict=True)
    ]
    others = Name.objects.in_bulk(set().union(*keys)) if any(keys) else {}
    pairs = [{(name.vendor, name.product) for name in chosen} for chosen in lists]
    wanted = {}  # {name: positions of the lists that look for it}
    for position, own in enumerate(keys):
        for name in (others[key] for key in own):
            wanted.setdefault((name.vendor, name.product), set()).add(position)
    numbers = [{} for _ in lists]  # {name: numbers of is_described_as}
    rows = Listing.objects.filter(names__overlap=list(others)).values("cve")
    contents = Vulnerability.objects.filter(cve__in=rows).exclude(status="Rejected")
    for content in contents.values_list("content", flat=True).iterator() if others else ():
        names = author_names(content)
        if len(names) != 1 or not (names := names & wanted.keys()):
            continue
        name = names.pop()
        for position in wanted[name]:
            if (products := described_by_nvd(content, pairs[position])) is None:
                continue
            count = numbers[position].setdefault(name, [0, 0, 0])
            count[0] += products <= pairs[position]
            count[1] += bool(products & pairs[position])
            count[2] += 1
    by_pair = {(name.vendor, name.product): name for name in others.values()}
    return [_sorted_out(*row, by_pair) for row in zip(lists, numbers, strict=True)]


def _sorted_out(chosen, counts, wanted):
    """(certain, doubts) of a list. `counts`: {name: numbers of is_described_as}"""
    found, doubts = [], []
    first = min(chosen, key=lambda name: name.pk, default=None)
    for pair, numbers in sorted(counts.items()):
        is_certain, is_likely = is_described_as(*numbers)
        if is_certain or is_likely:
            # A person decides for a paid edition: it can have its own versions.
            is_chosen = is_certain and not paid_edition_of(pair[1])
            (found if is_chosen else doubts).append((wanted[pair], first))
    return found, doubts


def _other_names(first):
    keys = {name.pk: name for name in first}
    shared = {}  # {other key: {key: number of CVEs that name both}}, and their total
    totals = {}
    for group in groups_of(keys) if keys else ():
        for key in group - keys.keys():
            totals[key] = totals.get(key, 0) + 1
            for own in group & keys.keys():
                counts = shared.setdefault(key, {})
                counts[own] = counts.get(own, 0) + 1
    others = Name.objects.in_bulk(list(shared))
    same = near((name.vendor, name.product) for name in first)
    others |= {name.pk: name for name in same if name.pk not in keys}
    likely = [
        (name, own)
        for key, name in sorted(others.items())
        for own in first
        if is_other_name((own.vendor, own.product), (name.vendor, name.product), 1, 1)
    ]
    counts = count_cves([name.pk for name, _ in likely])
    found, doubts = {}, {}
    for name, own in likely:
        pair = (own.vendor, own.product), (name.vendor, name.product)
        if is_other_name(*pair, totals.get(name.pk, 0), counts[name.pk]):
            found.setdefault(name.pk, (name, own))
        elif counts[name.pk]:
            doubts.setdefault(name.pk, (name, own))
    return list(found.values()), [doubts[key] for key in doubts.keys() - found.keys()]
