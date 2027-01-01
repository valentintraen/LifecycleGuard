"""What a trial would give after a collection: versions, end of life, products of the CVEs.

It uses the rules of the collection and of the automatic choices, on objects that are never saved.
"""

from django.utils import timezone

from catalog.inclusions import inclusion_text
from catalog.models import Component
from lifecycle import services as lifecycle
from lifecycle.automatic import key_of as match_key
from lifecycle.models import Product, ProductMatch
from matching.automatic import expected
from matching.choices import decision_of, detectors_of, doubts_text, label
from matching.installed import is_concerned, version_of
from matching.models import Index
from nvd import models as nvd
from vulns.rules import key_of

from .models import Installation
from .rules import changes, outcome

NO_ROW = 0  # key of a component that does not exist


def preview(entered, detectors, server, trial, contains=()):
    """`entered`: the component of the form, saved or not. None when nothing was found.

    `contains`: the inclusions of the form. Their CVEs are not looked for here.
    """
    own = outcome([(detector.type, result) for detector, result in trial.results])
    found = changes({}, own).opened
    if not found:
        return None
    component = _copy(entered, detectors)
    now = timezone.now()
    rows = [
        Installation(
            server=server,
            component=component,
            origin=origin,
            name=item.name,
            version=item.version,
            full_version=item.full_version,
            source_package=item.source,
            source_version=item.source_version,
            provider=item.provider,
            repository=item.repository,
            first_seen=now,
            last_seen=now,
        )
        for (origin, _), item in found.items()
    ]
    source = lifecycle.suggester()
    match = _match(component, source)
    # None too: a choice that the worker would remove is not read again.
    component._state.fields_cache["product_match"] = match
    states = _states(component, match, server, rows)
    products = _products(component, source, rows)
    return {
        "rows": [
            {"row": row, "eol": state, "cves": _cves(row, trial.release, match, products)}
            for row, state in zip(rows, states, strict=True)
        ],
        # The versions already known stay when one detector cannot answer.
        "is_partial": bool(own.reason),
        "is_active": entered.is_active,
        "contains": "; ".join(map(inclusion_text, contains)),
    }


def _copy(entered, detectors):
    """Beside the one of the form, which would be saved with what is written on it."""
    fields = ("eol_hint", "cve_names")
    values = {name: getattr(entered, name) for name in fields}
    component = Component(pk=entered.pk or NO_ROW, name=entered.name, **values)
    component._prefetched_objects_cache = {"detectors": detectors}
    return component


def _match(component, source):
    """The product of the dates: chosen by a person, or the one that the worker would choose."""
    saved = ProductMatch.objects.filter(component=component.pk).select_related("product").first()
    if saved and not saved.is_automatic:
        return _copy_of(saved, component)
    if not saved and component.manual_dates.exclude(eol_date=None).exists():
        return None
    targets = lifecycle.targets_of(component)
    name, reason = source.reliable(component.name, component.eol_hint, targets)
    if name is None:
        # The worker keeps its choice until the component changes.
        is_same = saved and saved.key == match_key(component)
        return _copy_of(saved, component) if is_same else None
    product = Product.objects.get(name=name)
    basis = saved.basis if saved and saved.product == product else lifecycle.EOL
    return ProductMatch(
        component=component, product=product, basis=basis, reason=reason, is_automatic=True
    )


def _copy_of(match, component):
    """With its basis: another date can count for this component."""
    values = {name: getattr(match, name) for name in ("product", "basis", "reason", "is_automatic")}
    return ProductMatch(component=component, **values)


def _states(component, match, server, rows):
    others = [
        row
        for row in server.installations.filter(ended_at=None)
        if row.component_id != component.pk
    ]
    context = lifecycle.Context({component.pk, *(row.component_id for row in others)})
    context.matches.pop(component.pk, None)
    if match:
        context.matches[component.pk] = match
    # A package of the distribution follows the system of the server, known by its collections.
    system = context.system_of([*others, *rows])
    return [context.state(row, system) for row in rows]


def _products(component, source, rows):
    """{names, reason, to_decide}"""
    if nvd.State.objects.exclude(covered_until=None).first() is None or not Index.objects.exists():
        return {"names": "", "reason": "The complete import of the NVD is not finished."}
    decision = decision_of(Component.objects.filter(pk=component.pk).first())
    if decision and not decision.is_automatic:
        chosen = list(decision.choices.all())
        is_doubtful = decision.detectors != detectors_of(component)
        why = "" if chosen else "A person decided that no product applies."
        if is_doubtful:
            why = "The detectors changed: the products must be confirmed again."
        names = label(chosen) if chosen else ""
        return {"names": names, "reason": why, "to_decide": is_doubtful}
    versions = {version for row in rows if (version := version_of(row))}
    chosen, to_check, note = expected(component, versions, source, decision)
    whole = {row.vendor for row in chosen if not row.product}
    shown = [row for row in chosen if not row.product or row.vendor not in whole]
    names = ", ".join(sorted(map(str, shown)))
    waiting = doubts_text(to_check)
    reason = waiting or ("" if names else note or "No product is certain.")
    return {"names": names, "reason": reason, "to_decide": bool(waiting or not names)}


def _cves(row, release, match, products):
    """What would be compared, without the CVEs themselves. `products`: see _products."""
    package, why = key_of(release, row)
    if package:
        return {"reason": "Compared with the CVEs of the packages of the distribution."}
    if not is_concerned(release, row):
        return {"reason": why}
    if lifecycle.is_system(match):
        return {"reason": "This is the system: its packages are checked one by one."}
    if version_of(row) is None:
        return {"reason": "This is not a version that can be compared: its CVEs stay unknown."}
    return products
