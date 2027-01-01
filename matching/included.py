"""Code of other software in a component, declared by a person or by the catalog.

Nobody publishes that this code is affected in this component: its CVEs are to review.
"""

import json

from django.db import transaction
from django.db.models import Q

from catalog.inclusions import product_of
from catalog.models import Component
from jobs.services import ensure_running
from nvd.feed import REJECTED
from nvd.models import Vulnerability

from . import failures, index
from .choices import cve_order, identifiers, texts_of
from .compare_names import packages_named
from .models import Choice, Decision, Index, Listing, Name, Result
from .names import described_as, other_names


def components_named(components):
    """Keys of the components whose code is in these ones: their products must be known."""
    names = {name for row in components for name, _ in row.includes if not product_of(name)}
    if not names:
        return set()
    query = Q()
    for name in names:
        query |= Q(name__iexact=name)
    return set(Component.objects.filter(query).values_list("pk", flat=True))


def _own_product(component):
    match = getattr(component, "product_match", None)
    return match and match.product


def _read(component):
    """[(name, words, component or None, [(vendor, product)])]"""
    found = []
    rows = Component.objects.select_related("product_match__product")
    for name, words in component.includes:
        if product := product_of(name):
            found.append((name, words, None, [product]))
            continue
        other = rows.filter(name__iexact=name).exclude(pk=component.pk).first()
        choices = Choice.objects.filter(decision__component=other) if other else []
        found.append((name, words, other, [(row.vendor, row.product) for row in choices]))
    return found


def _pending():
    """Keys of the decisions whose names can have changed."""
    decisions = Decision.objects.exclude(component__includes=[], included=[], included_state="")
    decisions = decisions.exclude(component__in=failures.waiting())
    decisions = list(decisions.select_related("component__product_match__product"))
    if not decisions:
        return []
    serial, found = Index.objects.values_list("serial", flat=True).filter(pk=1).first(), []
    for decision in decisions:
        try:
            is_current = _state(decision, serial)[1] == decision.included_state
        except Exception:
            is_current = False  # the update has the same error, and tells it
        if not is_current:
            found.append(decision)
    return found


def _texts(other):
    """Names of the packages of an included component."""
    return sorted(set(texts_of(other))) if other else []


def _state(decision, serial):
    """(what is read, its text)"""
    rows, own = _read(decision.component), _own_product(decision.component)
    state = [own and own.name, own and own.identifiers]
    for name, words, other, names in rows:
        product = other and _own_product(other)
        state.append([name, words, product and product.name, names, _texts(other)])
        if product_of(name):
            state.append(serial)  # the other names of the product
    return rows, json.dumps(state) if rows else ""


def is_needed():
    return bool(_pending())


def update(job, failed):
    """`failed`: see failures.attempt."""
    for decision in _pending():
        failures.attempt(failed, decision.component_id, _update, job, decision)


@transaction.atomic
def _update(job, decision):
    serial = Index.objects.values_list("serial", flat=True).filter(pk=1).first()
    rows, state = _state(decision, serial)
    own, included = _own_product(decision.component), []
    for name, words, other, names in rows:
        if other is None and names:
            first = list(Name.objects.filter(vendor=names[0][0], product=names[0][1]))
            names = [(n.vendor, n.product) for n in first]
            others = [name for name, _ in other_names(first)[0]]
            others += [name for name, _ in described_as([*first, *others])[0]]
            names += [(n.vendor, n.product) for n in others]
            is_same = own is not None and not set(names).isdisjoint(identifiers(own))
        else:
            # The dates of the same product: the same version numbers.
            is_same = own is not None and other is not None and own == _own_product(other)
        row = {"of": name, "about": words, "names": sorted(map(list, names))}
        included.append(row | {"has_same_versions": is_same, "packages": _texts(other)})
    # Only these fields: a person can decide meanwhile.
    Decision.objects.filter(pk=decision.pk).update(included=included, included_state=state)
    ensure_running(job)


def names_in(decision):
    return [tuple(name) for row in decision.included for name in row["names"]]


def packages_of_part(part):
    return packages_named([product for _, product in part["names"]], part.get("packages", ()))


def packages_in(decision):
    return set().union(*map(packages_of_part, decision.included))


def left_out(decision):
    """[(name, words, number, last CVEs)]: what the words of the included code do not find.

    These CVEs are displayed nowhere else, and a wrong word would leave them all out.
    """
    if decision is None:
        return []
    found = []
    # The words of another part, or the software itself, can find them.
    own = Result.objects.filter(checked__component=decision.component_id, closed_at=None)
    for part in decision.included:
        if not part["about"]:
            continue
        cves = Listing.objects.filter(index.named_by(part["names"], packages_of_part(part)))
        rows = Vulnerability.objects.filter(cve__in=cves.values("cve")).exclude(status=REJECTED)
        rows = rows.exclude(cve__in=own.values("cve"))
        # See compare_names.is_about.
        is_about = Q(description="")
        for word in part["about"]:
            is_about |= Q(description__icontains=word)
        cves = sorted(rows.exclude(is_about).values_list("cve", flat=True), key=cve_order)
        if cves:
            found.append((part["of"], ", ".join(part["about"]), len(cves), cves[:-4:-1]))
    return found


def text_of(decision):
    """What is looked for, for the pages, or ""."""
    if decision.included_state == "" and decision.component.includes:
        return "It contains code of other products, which is not compared yet."
    texts = []
    for row in decision.included:
        text = f"It contains code of {row['of']}"
        if not row["names"]:
            texts.append(f"{text}, whose products are not known: its CVEs are not looked for.")
            continue
        about = f" about {' or '.join(row['about'])}" if row["about"] else ""
        texts.append(f"{text}: its CVEs{about} are to review.")
    return " ".join(texts)
