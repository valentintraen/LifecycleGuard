"""Products of the CVEs chosen without a person, when there is no doubt. Only the worker runs it.

What is not certain is never chosen, but it is signaled as soon as one of its CVEs can concern an
installed version: "none found" would hide it.
"""

import json
from dataclasses import dataclass, field
from time import monotonic

from django.db import transaction
from django.utils import timezone

from audit.log import record
from catalog.models import Component
from jobs.services import ensure_running
from lifecycle import services as lifecycle

from . import choices as chosen_by_hand
from . import failures, included
from .choices import (
    can_concern,
    close_results,
    detectors_of,
    identifiers,
    label,
    texts_of,
    with_editions,
)
from .compare_names import chooser
from .installed import open_rows, version_of
from .models import Choice, Decision, Index, Listing, Name
from .names import described_as, groups_of, is_used, near, other_names, paid_editions
from .rules import is_one_product, is_vendor_known, own_name, paid_edition_of, slug, slugs

# Add 1 when a change of the criteria can change a choice: everything is then evaluated again.
CRITERIA = 3

CATALOG = "named by the catalog"
SAME_NAME = "same name, and no other product has it"
NOT_CHOSEN = "same name, but not certain"
OTHER_NAME = "perhaps another name of"
PAID_EDITION = "paid edition of"
REFUSED = "left out by a person, but it can concern a new version"


@dataclass
class Proposal:
    reasons: dict = field(default_factory=dict)  # {(vendor, product): reason}
    note: str = ""
    doubts: list = field(default_factory=list)  # [[vendor, product, why]]


# What has to be evaluated


def _components():
    """{component key: {(version, is partial)}} of what is compared with the NVD."""
    found = {}
    for row in open_rows():
        versions = found.setdefault(row.component_id, set())
        if version := version_of(row):
            versions.add(version)
    # Their products are needed too, even if they are not installed.
    rows = Component.objects.filter(pk__in=found).exclude(includes=[])
    for key in included.components_named(rows):
        found.setdefault(key, set())
    return found


def key_of(component):
    """What the choice depends on. When only the CVEs change, nothing is removed."""
    match = getattr(component, "product_match", None)
    product = match and match.product and match.product.name
    detectors = detectors_of(component)
    names = component.cve_names
    return json.dumps([CRITERIA, component.name, names, product, detectors])


def _state(component, versions):
    match = getattr(component, "product_match", None)
    product = match and match.product
    known = [product.label, product.aliases, product.identifiers] if product else []
    return json.dumps([key_of(component), known, sorted(versions)])


def is_current(decision, version):
    """Was the choice made for this version, and with what is known now?"""
    if not decision.is_automatic:
        return True
    try:
        key, known, versions = json.loads(decision.evaluated)
    except ValueError:
        return False
    now = json.loads(_state(decision.component, []))
    return [key, known] == now[:2] and list(version) in versions


def _pending():
    """[(component, versions)] whose choice does not follow the last data."""
    installed = _components()
    rows = Component.objects.filter(pk__in=installed).order_by("pk")
    rows = rows.select_related("product_match__product", "nvd_decision")
    serial = Index.objects.values_list("serial", flat=True).filter(pk=1).first() or 0
    rows = rows.exclude(pk__in=failures.waiting()).prefetch_related("detectors")
    return [
        (component, installed[component.pk])
        for component in rows
        if _must_evaluate(component, installed[component.pk], serial)
    ]


def _must_evaluate(component, versions, serial):
    decision = chosen_by_hand.decision_of(component)
    if decision is None:
        return True
    if not decision.is_automatic:
        return False
    try:
        return decision.serial < serial or decision.evaluated != _state(component, versions)
    except Exception:
        return True  # the evaluation has the same error, and tells it


def is_needed():
    return bool(_pending()) or included.is_needed()


def run(job, end, failed=None):
    """Return False if the time is over before the end. `failed`: see failures.attempt."""
    failed = set() if failed is None else failed
    source = None
    for component, versions in _pending():
        if monotonic() > end:
            return False
        source = source or lifecycle.suggester()
        failures.attempt(failed, component.pk, _evaluate_one, job, component, versions, source)
    included.update(job, failed)
    return True


@transaction.atomic
def _evaluate_one(job, component, versions, source):
    _evaluate(component, versions, source)
    ensure_running(job)


# Criteria


def propose(component, source):
    """The products without doubt. See the architecture document."""
    note, first, vendors, reason = "", [], [], ""
    if component.cve_names:
        pairs = {(vendor, product) for vendor, product in component.cve_names}
        first = [name for pair in pairs if pair[1] for name in _named(*pair)]
        vendors = [pair for pair in pairs if not pair[1] and is_vendor_used(pair[0])]
        reason = CATALOG
        known = {(name.vendor, name.product) for name in first} | set(vendors)
        if missing := [f"{v} / {p or '*'}" for v, p in component.cve_names if (v, p) not in known]:
            note = f"Named by the catalog, but used by no CVE: {', '.join(missing)}."
    product = _own_eol_product(component, source)
    if not first and not vendors and product:
        first = [name for pair in set(identifiers(product)) for name in _named(*pair)]
        reason = f"identifier of {product.label}, its product of endoflife.date"
    if not first and not vendors:
        first, why = _same_name(component)
        reason, note = SAME_NAME, " ".join(filter(None, [note, why]))
    pairs = [*vendors, *((name.vendor, name.product) for name in first)]
    found = Proposal(dict.fromkeys(pairs, reason), note)
    certain, doubts = other_names(first)
    same, perhaps = described_as([*first, *(name for name, _ in certain)])
    spelled, unsure = other_names([name for name, _ in same])
    certain, doubts = certain + same + spelled, doubts + perhaps + unsure
    # A name can also be shared with one of these other names only: it is never certain.
    others = [name for name, _ in [*certain, *doubts]]
    for rows in other_names([*first, *others]) if others else ():
        doubts += rows
    known = found.reasons.keys() | {(name.vendor, name.product) for name, _ in certain}
    whys = {(name.vendor, name.product): f"{OTHER_NAME} {other}" for name, other in doubts}
    for name, other in paid_editions([*first, *(name for name, _ in certain)]):
        whys[name.vendor, name.product] = f"{PAID_EDITION} {other}"
    found.doubts = [[*pair, why] for pair, why in sorted(whys.items()) if pair not in known]
    for name, other in certain:
        text = f"other name of {other}, chosen because: {reason}"
        found.reasons.setdefault((name.vendor, name.product), text[:300])
    return found


def _named(vendor, product):
    names = Name.objects.filter(vendor=vendor, product=product)
    return names if is_used(names) else []


def is_vendor_used(vendor):
    return is_used(Name.objects.filter(vendor=vendor))


def _own_eol_product(component, source):
    """The product of its dates, unless it is only the catalog or a person that names it."""
    match = getattr(component, "product_match", None)
    if not match or not match.product:
        return None
    targets = lifecycle.targets_of(component)
    is_own = source.names_it(match.product.name, component.name, targets)
    return match.product if is_own else None


def _same_name(component):
    """([names], why there is none)"""
    own = own_name(component.name)
    names = [
        name
        for name in Name.objects.filter(slug=slug(component.name)).order_by("pk")
        if own_name(name.product) == own and is_vendor_known(name.vendor) and is_used([name])
    ]
    if not names:
        return [], "No product of the CVEs is certain for this component."
    keys = {name.pk: name.vendor for name in names}
    if is_one_product(keys, groups_of(keys)):
        return names, ""
    shown = ", ".join(map(str, names[:5])) + (", …" if len(names) > 5 else "")
    return [], f"Several products have this name: {shown}."


# Result


def _evaluate(component, versions, source):
    Component.objects.select_for_update(no_key=True).get(pk=component.pk)
    now = timezone.now()
    # Read first: what is imported during the evaluation is read again the next time.
    serial = Index.objects.values_list("serial", flat=True).get(pk=1)
    values = {"is_automatic": True, "decided_at": now, "detectors": detectors_of(component)}
    decision, is_new = Decision.objects.get_or_create(component=component, defaults=values)
    if not decision.is_automatic:
        return  # a person decided meanwhile
    state, key = _state(component, versions), key_of(component)
    if decision.evaluated == state and not _is_concerned(component, decision):
        Decision.objects.filter(pk=decision.pk).update(serial=serial)
        return
    proposal = propose(component, source)
    former = list(decision.choices.all())
    refused = {(row.vendor, row.product): row for row in decision.refusals.all()}
    is_changed = _write_choices(decision, former, refused, proposal, key)
    rows = list(decision.choices.all())
    if is_changed:
        decision.decided_at = now
        details = {"products": [label(None if is_new else former), label(rows)]}
        if added := sorted({row.reason for row in rows} - {row.reason for row in former}):
            details["reason"] = "; ".join(added)[:1000]
        record(None, "NVD products chosen automatically", component, details)
    if not rows and not component.includes:
        close_results(component)
    if not refused and all(row.is_automatic for row in rows):
        decision.detectors = detectors_of(component)
    decision.doubts = proposal.doubts
    decision.to_check = _to_check(component, rows, refused, versions, proposal.doubts)
    decision.note, decision.key = proposal.note, key
    decision.evaluated, decision.serial = state, serial
    decision.save()


def expected(component, versions, source, decision):
    """(choices, what is left to decide, note) that `_evaluate` would give. Nothing is saved.

    `decision`: the automatic one that exists, or None.
    """
    proposal = propose(component, source)
    former = list(decision.choices.all()) if decision else []
    refusals = decision.refusals.all() if decision else []
    refused = {(row.vendor, row.product): row for row in refusals}
    if decision and decision.key != key_of(component):
        former = [row for row in former if not row.is_automatic]
    is_chosen = chooser(former)
    rows = former + [
        Choice(vendor=vendor, product=product, is_automatic=True, reason=reason)
        for (vendor, product), reason in sorted(proposal.reasons.items())
        if (vendor, product) not in refused and not is_chosen((vendor, product))
    ]
    to_check = _to_check(component, rows, refused, versions, proposal.doubts)
    return rows, to_check, proposal.note


def _is_concerned(component, decision):
    """Can the CVEs changed since the last evaluation change the choice?"""
    pairs = [(row.vendor, row.product) for row in decision.choices.all()]
    pairs += [(row.vendor, row.product) for row in decision.refusals.all()]
    pairs += [(vendor, product) for vendor, product, _ in decision.doubts]
    searched = slugs(texts_of(component)) | {
        slug(product) for _, product in component.cve_names if product
    }
    match = getattr(component, "product_match", None)
    if match and match.product:
        searched |= {slug(product) for _, product in identifiers(match.product)}
    searched |= {slug(product) for _, product in pairs if product}
    vendors = [vendor for vendor, product in component.cve_names if not product]
    names = Name.objects.filter(slug__in=searched) | Name.objects.filter(vendor__in=vendors)
    keys = {*names.values_list("pk", flat=True), *near(pairs).values_list("pk", flat=True)}
    keys |= set(with_editions(searched).values_list("pk", flat=True))
    changed = Listing.objects.filter(serial__gt=decision.serial, names__overlap=list(keys))
    return changed.exists()


def _write_choices(decision, former, refused, proposal, key):
    """Add what is proposed and nobody refused. Return False if nothing changed."""
    is_chosen, is_changed = chooser(former), False
    known = {(row.vendor, row.product): row for row in former}
    for pair, reason in sorted(proposal.reasons.items()):
        row = known.get(pair)
        if row and row.is_automatic and row.reason != reason:
            row.reason = reason
            row.save()
        if pair in refused or is_chosen(pair):
            continue
        vendor, product = pair
        Choice.objects.create(
            decision=decision, vendor=vendor, product=product, is_automatic=True, reason=reason
        )
        is_changed = True
    if decision.key == key:
        return is_changed
    for pair, row in known.items():
        if row.is_automatic and pair not in proposal.reasons:
            row.delete()
            is_changed = True
    return is_changed


def _to_check(component, rows, refused, versions, doubts):
    """What nobody chose, and that can concern an installed version."""
    is_chosen, found = chooser(rows), []
    known = {(vendor, product) for vendor, product, _ in doubts}
    for name in with_editions(slugs(texts_of(component))).order_by("pk"):
        pair = name.vendor, name.product
        is_paid = bool(paid_edition_of(name.product))
        if is_chosen(pair) or pair in refused or (is_paid and pair in known):
            continue
        if can_concern([name], versions, unless=is_chosen if is_paid else None):
            found.append([*pair, NOT_CHOSEN])
    for vendor, product, why in doubts:
        pair = vendor, product
        if is_chosen(pair) or pair in refused or any(pair == tuple(item[:2]) for item in found):
            continue
        is_paid = why.startswith(PAID_EDITION)
        if can_concern(_named(*pair), versions, unless=is_chosen if is_paid else None):
            found.append([*pair, why])
    for pair, row in refused.items():
        new = versions - {tuple(version) for version in row.versions}
        if new and can_concern(_named(*pair), new):
            found.append([*pair, REFUSED])
    return found
