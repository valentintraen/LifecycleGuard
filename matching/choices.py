"""Products suggested for the components, and what a person decides."""

from collections import Counter
from dataclasses import dataclass, field
from hashlib import sha256

from django.db import transaction
from django.db.models import Case, Count, Max, Q, When
from django.db.models.functions import Length
from django.utils import timezone
from django.utils.functional import cached_property

from audit.log import record
from catalog.models import Component, Detector
from lifecycle import services as lifecycle
from lifecycle.models import Product
from lifecycle.rules import variants
from nvd.feed import REJECTED
from nvd.models import Vulnerability

from . import index
from .compare_names import chooser, packages_named
from .installed import open_rows, version_of, versions_by_component
from .models import Choice, Decision, Listing, Name, Refusal, Result
from .rules import looks_related, paid_edition_of, slug, slugs, without_edition, words
from .verdict import NOT_AFFECTED, assess, cpe_name, details, is_numbered_by_year, looks_alike

MAX_SUGGESTIONS = 12
MAX_FOUND = 30
MAX_VENDOR = 1000  # products that can be chosen together
EXAMPLES = 3
# Decision.key of a list made by a person since the editions are among the suggestions.
EDITIONS_SHOWN = "editions"
COMPARED = 50  # CVEs whose versions are compared with the installed one


def detectors_of(component):
    return "\n".join(str(detector) for detector in component.detectors.all())


# What waits for a person


def waiting(components=None):
    """{component key: why} of the installed components that need a decision."""
    installed = {row.component_id for row in open_rows(components, is_in_service=True)}
    components = Component.objects.filter(pk__in=installed)
    components = components.prefetch_related("detectors", "nvd_decision__choices")
    components = list(components.prefetch_related("nvd_decision__refusals"))
    found, searched = {}, {}
    for component in components:
        decision = decision_of(component)
        if decision is None or decision.is_pending:
            continue  # the worker does it first
        if decision.detectors != detectors_of(component):
            found[component.pk] = "The detectors changed since the decision"
        elif decision.is_automatic:
            if why := to_decide(decision):
                found[component.pk] = why
        else:
            for item in slugs(texts_of(component)):
                searched.setdefault(item, []).append((component.pk, decision))
    new = Name.objects.none()
    if searched:
        rows = [decision for rows in searched.values() for _, decision in rows]
        dates = [row.decided_at for row in rows if row.known is None]
        is_new = Q(created_at__gt=min(dates)) if dates else Q(pk=None)
        if numbers := [row.known for row in rows if row.known is not None]:
            is_new |= Q(pk__gt=min(numbers))
        new = with_editions(searched, Name.objects.filter(is_new))
    for name in new.order_by("pk"):
        rows = [*searched.get(name.slug, []), *searched.get(_edition_slug(name), [])]
        for pk, decision in rows:
            chosen = chooser(list(decision.choices.all()))
            if decision.is_new(name) and not chosen((name.vendor, name.product)):
                found.setdefault(pk, f"New product with this name: {name}")
    decisions = {pk: row for rows in searched.values() for pk, row in rows if pk not in found}
    lists = _Lists(decisions.values())
    for pk, decision in decisions.items():
        if name := next(lists.hidden_editions(decision), None):
            found[pk] = f"New product with this name: {name}"
        elif name := next(lists.author_names_to_check(decision), None):
            found[pk] = f"Perhaps another name of the chosen products: {name}"
    decided = [row for row in map(decision_of, components) if row and not row.is_pending]
    for pk, names in unused(decided).items():
        found.setdefault(pk, unused_text(names))
    return found


def unused(decisions):
    """{component key: chosen names that no CVE uses any more}, after a correction of the NVD.

    Their new name is not known: nothing is found, and it would not be told.
    """
    chosen = [(row.component_id, choice) for row in decisions for choice in row.choices.all()]
    # While the CVEs are listed again, after an update, any name can look unused.
    if not chosen or not index.is_complete():
        return {}
    query = Q(pk=None)
    for _, choice in chosen:
        own = Q(vendor=choice.vendor)
        query |= own & Q(product=choice.product) if choice.product else own
    keys = {}  # {(vendor, product or ""): keys}
    for vendor, product, key in Name.objects.filter(query).values_list("vendor", "product", "pk"):
        keys.setdefault((vendor, product), set()).add(key)
        keys.setdefault((vendor, ""), set()).add(key)
    used, found = index.used(set().union(*keys.values())), {}
    for component, choice in chosen:
        if used.isdisjoint(keys.get((choice.vendor, choice.product), ())):
            found.setdefault(component, []).append(str(choice))
    return found


def unused_text(names):
    more = f", and {len(names) - 5} others" if len(names) > 5 else ""
    return f"No CVE uses this chosen name any more: {', '.join(names[:5])}{more}"


class _Lists:
    """The lists made by persons. What they need is read together, and not once for each list."""

    def __init__(self, decisions):
        self.decisions = list(decisions)
        self.versions = versions_by_component([row.component_id for row in self.decisions])

    def versions_of(self, decision):
        return self.versions.get(decision.component_id, set())

    def _by_decision(self, results):
        return {row.pk: found for row, found in zip(self.decisions, results, strict=True)}

    @cached_property
    def _editions(self):
        """{decision key: names}, only for the lists made before the editions were displayed."""
        former = [row for row in self.decisions if row.key != EDITIONS_SHOWN]
        searched = [slugs(texts_of(row.component)) for row in former]
        found = editions_of(searched) if former else []
        return {row.pk: names for row, names in zip(former, found, strict=True)}

    @cached_property
    def _paid_editions(self):
        from .names import paid_editions_of  # it reads this module

        rows = [[row for row in one.choices.all() if row.product] for one in self.decisions]
        return self._by_decision(paid_editions_of(rows))

    @cached_property
    def _described(self):
        from .names import described_as_of  # it reads this module

        pairs = [
            {(row.vendor, row.product) for row in one.choices.all() if row.product}
            for one in self.decisions
        ]
        query = Q(pk=None)
        for vendor, product in set().union(*pairs):
            query |= Q(vendor=vendor, product=product)
        names = {(name.vendor, name.product): name for name in Name.objects.filter(query)}
        lists = [[names[pair] for pair in own if pair in names] for own in pairs]
        return self._by_decision(described_as_of(lists))

    def author_names(self, decision):
        """Names that only the authors of the CVEs use for the products of this list."""
        chosen = chooser(list(decision.choices.all()))
        same, doubts = self._described[decision.pk]
        return [name for name, _ in same + doubts if not chosen((name.vendor, name.product))]

    def author_names_to_check(self, decision):
        """Those that the person neither chose nor left out, and that can concern a version."""
        refused = {(row.vendor, row.product): row.versions for row in decision.refusals.all()}
        for name in self.author_names(decision):
            known = {tuple(version) for version in refused.get((name.vendor, name.product), ())}
            if can_concern([name], self.versions_of(decision) - known):
                yield name

    def hidden_editions(self, decision):
        """Editions that the person who made this list could not see."""
        chosen, was_shown = chooser(list(decision.choices.all())), decision.key == EDITIONS_SHOWN

        def is_new(name):
            return (decision.is_new(name) or not was_shown) and not chosen(
                (name.vendor, name.product)
            )

        versions = self.versions_of(decision)
        for name in self._editions.get(decision.pk, ()):
            unless = chosen if paid_edition_of(name.product) else None
            if is_new(name) and can_concern([name], versions, unless=unless):
                yield name
        for name, _ in self._paid_editions[decision.pk]:
            if is_new(name) and can_concern([name], versions, unless=chosen):
                yield name


def _edition_slug(name):
    return slug(paid_edition_of(name.product) or without_edition(name.product))


def with_editions(names, rows=None):
    """Rows of Name with one of these slugs, then the editions: `nginx open source` for `nginx`."""
    rows, query = Name.objects.all() if rows is None else rows, Q(pk=None)
    for name in names:
        query |= Q(slug__startswith=name)
    likely = rows.filter(query).only("pk", "product", "slug")
    keys = [row.pk for row in likely if row.slug in names or _edition_slug(row) in names]
    return rows.filter(pk__in=keys)


def editions_of(searched):
    """The editions alone of each group of slugs: see with_editions. Read together."""
    query, by_edition = Q(pk=None), {}
    for name in set().union(*searched):
        query |= Q(slug__startswith=name)
    for row in Name.objects.filter(query).order_by("pk"):
        by_edition.setdefault(_edition_slug(row), []).append(row)
    return [
        sorted(
            (
                row
                for name in names
                for row in by_edition.get(name, ())
                if row.slug not in names and row.slug.startswith(tuple(names))
            ),
            key=lambda row: row.pk,
        )
        for names in searched
    ]


def to_decide(decision):
    """What the worker could not decide, or ""."""
    if not decision.is_automatic or decision.is_pending:
        return ""
    if not decision.choices.all():
        return decision.note or "No product is certain."
    return doubts_text(decision.to_check)


def doubts_text(to_check):
    names = [f"{vendor or 'unknown vendor'} / {name} ({why})" for vendor, name, why in to_check]
    if not names:
        return ""
    more = f", and {len(names) - 5} others" if len(names) > 5 else ""
    return f"It can also be: {'; '.join(names[:5])}{more}."


def decision_of(component):
    return getattr(component, "nvd_decision", None)


def texts_of(component):
    """Names to search for: the component, its packages and its images."""
    texts = variants(component.name)
    for detector in component.detectors.all():
        if detector.type == Detector.Type.PACKAGE and not set(detector.target) & set("*?["):
            texts += variants(detector.target)
        elif detector.type == Detector.Type.DOCKER:
            texts += variants(detector.target.rpartition("/")[2])
    return texts


def packages_of(decision):
    """Names of the packages of this software. The products of a vendor are not read here."""
    products = [row.product for row in decision.choices.all()]
    return packages_named(products, texts_of(decision.component))


def only_packages(decisions):
    """{component key: text} of those without any product, for the CVEs that name their package.

    Without a product they are not compared, and nothing else would say that they exist.
    """
    rows = [row for row in decisions if not row.choices.all() and not row.included]
    wanted, found = {row.component_id: packages_of(row) for row in rows}, {}
    if not wanted:
        return {}
    listed = Listing.objects.filter(packages__overlap=sorted(set().union(*wanted.values())))
    listed = [(cve, set(names)) for cve, names in listed.values_list("cve", "packages")]
    for component, names in wanted.items():
        cves = sorted((cve for cve, own in listed if own & names), key=cve_order, reverse=True)
        if cves:
            more = f", and {len(cves) - 5} others" if len(cves) > 5 else ""
            text = f"{', '.join(cves[:5])}{more}."
            found[component] = (
                f"{len(cves)} CVEs name a package of this component, and are not compared: {text}"
            )
    return found


# Suggestions


@dataclass
class Candidate:
    """A product, or every product of a vendor, that can be chosen."""

    vendor: str
    product: str
    value: str
    keys: list
    reasons: list = field(default_factory=list)
    is_chosen: bool = False
    number: int = 0
    examples: list = field(default_factory=list)
    is_different: bool = False
    is_automatic: bool = False
    products: list = field(default_factory=list)

    @property
    def needs_own_decision(self):
        """Never selected with the others (UX-5)."""
        return not self.product or self.is_different

    @property
    def label(self):
        return f"{self.vendor or 'unknown vendor'} / {self.product or 'all products'}"


def _eol_product(component):
    """(product of endoflife.date, was it confirmed)"""
    match = getattr(component, "product_match", None)
    if match:
        return match.product, True
    found = lifecycle.suggestions(lifecycle.suggester(), component)
    return (Product.objects.filter(name=found[0][0]).first() if found else None), False


def candidates(component, search="", cut=None):
    """The chosen products, then the suggestions, then those of a search.

    `cut`: receives {"same": number of the products with the same name that are not returned,
    "found": number of those that match the search, when it is more than those returned}.
    """
    cut = {} if cut is None else cut
    decision = decision_of(component)
    chosen = list(decision.choices.all()) if decision else []
    found, texts = {}, texts_of(component)

    def add(names, reason):
        for name in names:
            item = found.get((name.vendor, name.product))
            if item is None:
                item = Candidate(name.vendor, name.product, f"name:{name.pk}", [name.pk])
                found[name.vendor, name.product] = item
            if reason not in item.reasons:
                item.reasons.append(reason)

    for choice in chosen:
        if choice.product:
            names = Name.objects.filter(vendor=choice.vendor, product=choice.product)
            add(names, choice.reason if choice.is_automatic else "chosen by a person")
    # What is waited for is always displayed: it must be possible to leave it out.
    for vendor, name, why in decision.to_check if decision else ():
        add(Name.objects.filter(vendor=vendor, product=name), why)
    if decision and not decision.is_automatic:
        lists = _Lists([decision])
        add(list(lists.hidden_editions(decision)), "same name")
        add(lists.author_names(decision), "perhaps another name of the chosen products")
    for refusal in decision.refusals.all() if decision else ():
        names = Name.objects.filter(vendor=refusal.vendor, product=refusal.product)
        add(names, "left out by a person")
    product, is_confirmed = _eol_product(component)
    if product:
        texts += [product.name, product.label, *product.aliases]
        state = "chosen" if is_confirmed else "suggested"
        for vendor, name in identifiers(product):
            names = Name.objects.filter(vendor=vendor, product=name)
            add(names, f"identifier of {product.label}, the {state} product of endoflife.date")
    room = MAX_SUGGESTIONS - len(found)
    same = with_editions(slugs(texts))
    if room > 0:
        add(_most_used(same, room), "same name")
    own = slug(component.name)
    room = MAX_SUGGESTIONS - len(found)
    if room > 0 and len(own) > 3 and not Name.objects.filter(slug=own).exists():
        # mysqlsh is "mysql_shell" for the NVD.
        add(_most_used(Name.objects.filter(slug__startswith=own), room), "name that starts alike")
    direct = set(found)
    room = MAX_SUGGESTIONS - len(found)
    if room > 0 and found:
        add(_named_together(found, [words(text) for text in texts], room), "used in the same CVEs")
    if search_words := words(search):
        names = Name.objects.all()
        for word in search_words[:5]:
            names = names.filter(vendor__contains=word) | names.filter(product__contains=word)
        add(_most_used(names, MAX_FOUND, slug(search)), "found by the search")
        if (number := names.count()) > MAX_FOUND:
            cut["found"] = number
    if left := set(same.values_list("vendor", "product")) - found.keys():
        cut["same"] = len(left)

    rows = list(found.values())
    vendors = _vendors(rows, chosen, texts, search_words, {vendor for vendor, _ in direct})
    is_chosen = {(choice.vendor, choice.product): choice.is_automatic for choice in chosen}
    for row in rows + vendors:
        row.is_chosen = (row.vendor, row.product) in is_chosen
        row.is_automatic = is_chosen.get((row.vendor, row.product), False)
    rows = vendors + rows
    _describe(rows, component)
    rows.sort(key=lambda row: not row.is_chosen)
    return rows


def identifiers(product):
    """Yield the (vendor, product) of its CPE names."""
    for text in product.identifiers:
        try:
            yield cpe_name(text + ":*" * (13 - text.count(":") - 1))
        except ValueError:
            continue


def _most_used(names, number, wanted=None):
    """Hundreds of products can have the same name. `wanted`: slug of the search.

    Only the CVEs of the 500 closest names are counted: this name, then the shortest ones.
    """
    is_other = Case(When(slug=wanted or "", then=0), default=1)
    names = list(names.order_by(is_other, Length("product"), "pk")[:500])
    counts = count_cves([name.pk for name in names])
    if wanted:
        exact = sorted((n for n in names if n.slug == wanted), key=lambda n: (-counts[n.pk], n.pk))
        others = [name for name in names if name.slug != wanted]
        others.sort(key=lambda name: (-counts[name.pk], name.pk))
        return [*exact, *others][:number]
    return sorted(names, key=lambda name: (-counts[name.pk], name.pk))[:number]


def count_cves(keys, beside_another=False):
    """Number of CVEs of each name. `beside_another`: only those that have another name too."""
    counts, wanted = Counter(), set(keys)
    if keys:
        rows = Listing.objects.filter(names__overlap=keys).values_list("names", flat=True)
        if beside_another:
            rows = rows.filter(names__len__gt=1)
        for names in rows.iterator(chunk_size=5000):
            counts.update(wanted.intersection(names))
    return counts


def _named_together(found, names, room):
    """The author of a CVE has its own names for the product that the NVD describes."""
    keys = [key for item in found.values() for key in item.keys]
    counts = Counter()
    for row in Listing.objects.filter(names__overlap=keys).values_list("names", flat=True)[:5000]:
        counts.update(row)
    for key in keys:
        counts.pop(key, None)
    common = Name.objects.in_bulk([key for key, _ in counts.most_common(500)])
    related = [name for name in common.values() if looks_related(names, name.vendor, name.product)]
    return sorted(related, key=lambda name: (-counts[name.pk], name.pk))[:room]


def _vendors(rows, chosen, texts, search_words, direct):
    """Go has one product for each of its modules: they can be chosen together.

    Not when a product of the vendor has the name of the component: the others are not related.
    """
    names, vendors = [words(text) for text in texts], {row.vendor for row in rows} - {""}
    wanted = {vendor for vendor in vendors - direct if looks_related(names, vendor, "")}
    wanted |= {vendor for vendor in vendors if looks_related([search_words], vendor, "")}
    wanted |= {choice.vendor for choice in chosen if not choice.product}
    sizes = Name.objects.filter(vendor__in=wanted).values_list("vendor").annotate(Count("pk"))
    found = []
    for vendor, size in sorted(sizes):
        if not 1 < size <= MAX_VENDOR:
            continue
        own = list(Name.objects.filter(vendor=vendor).order_by("product"))
        item = Candidate(vendor, "", f"vendor:{own[0].pk}", [name.pk for name in own])
        item.products = [name.product for name in own]
        found.append(item)
    return found


def _describe(rows, component):
    """Number of CVEs, the last ones, and whether their versions look like the installed one."""
    versions = [found for row in open_rows([component.pk]) if (found := version_of(row))]
    by_key = {}
    for row in rows:
        for key in row.keys:
            by_key.setdefault(key, []).append(row)
    listed = {id(row): [] for row in rows}
    query = Listing.objects.filter(names__overlap=list(by_key)).values_list("cve", "names")
    for cve, names in query if by_key else ():
        for row in {id(row): row for key in names for row in by_key.get(key, ())}.values():
            listed[id(row)].append(cve)
    recent = {
        id(row): sorted(listed[id(row)], key=cve_order, reverse=True)[:COMPARED] for row in rows
    }
    needed = {cve for cves in recent.values() for cve in cves}
    contents = dict(Vulnerability.objects.filter(cve__in=needed).values_list("cve", "content"))
    for row in rows:
        row.number = len(listed[id(row)])
        chosen = chooser([row])
        cves = recent[id(row)]
        for cve in cves[:EXAMPLES]:
            shown = details(contents.get(cve), chosen)
            row.examples.append((cve, "; ".join((shown.nvd or shown.author)[:3])))
        texts = [contents.get(cve) for cve in cves]
        likeness = [looks_alike(version, texts, chosen) for version, _ in versions]
        row.is_different = (
            bool(likeness)
            and all(found is False for found in likeness)
            and not _can_concern(listed[id(row)], versions, chosen)
        )


def can_concern(names, versions, unless=None):
    """`names`: rows of Name.

    `unless`: function of the chosen products, for another edition. Only what their own CVEs do not
    say counts, except about versions that are numbered by year when the installed one is not.
    """
    keys = [name.pk for name in names]
    if not keys or not versions:
        return False
    cves = list(Listing.objects.filter(names__overlap=keys).values_list("cve", flat=True))
    return _can_concern(cves, versions, chooser(names), unless)


def _can_concern(cves, versions, chosen, unless=None):
    """Can one of these CVEs, old ones included, concern an installed version?"""
    rows = Vulnerability.objects.filter(cve__in=cves).exclude(status=REJECTED)
    if unless is not None:
        return any(
            assess(content, version, chosen, is_partial).kind != NOT_AFFECTED
            and assess(content, version, unless, is_partial).kind == NOT_AFFECTED
            and not is_numbered_by_year(version, content, chosen)
            for content in rows.values_list("content", flat=True).iterator(chunk_size=500)
            for version, is_partial in versions
        )
    return any(
        assess(content, version, chosen, is_partial).kind != NOT_AFFECTED
        for content in rows.values_list("content", flat=True).iterator(chunk_size=500)
        for version, is_partial in versions
    )


def cve_order(cve):
    """The most recent first, with reverse: CVE-2026-10000 comes before CVE-2026-9999."""
    return [int(number) for number in cve[4:].split("-")]


# Decision


def names_from(values):
    """{(vendor, product)} of the values of a form, or None if one of them is not known."""
    found = set()
    for value in values:
        kind, _, key = value.partition(":")
        if kind not in ("name", "vendor") or not key.isdecimal() or len(key) > 9:
            return None
        name = Name.objects.filter(pk=int(key)).first()
        if name is None or (kind == "vendor" and not name.vendor):
            return None
        found.add((name.vendor, name.product if kind == "name" else ""))
    return found


def last_name():
    """Key of the last name. They are added one import at a time: a later one has a greater key."""
    return Name.objects.aggregate(last=Max("pk"))["last"] or 0


def signature(component):
    """What the page sends back, to know which detectors were displayed."""
    return sha256(detectors_of(component).encode()).hexdigest()


@transaction.atomic
def decide(author, component_pk, names, shown=None, seen=None, detectors=None, known=None):
    """`names`: {(vendor, product)}, empty when no product applies, None to choose automatically.

    `shown`: names displayed to the person, None for all of them. What they did not see is neither
    chosen nor refused: return False if the decision would remove it.
    `seen`: the installed versions that were displayed, None for all of them.
    `detectors`: signature of those that were displayed, None for the current ones. With others, it
    can be another software: return False.
    `known`: last_name() when the page was displayed, None for now. The later names are signaled.
    """
    known = last_name() if known is None else min(known, last_name())
    component = Component.objects.select_for_update(no_key=True).get(pk=component_pk)
    if names is not None and detectors is not None and detectors != signature(component):
        return False
    former = Decision.objects.select_for_update().filter(component=component).first()
    before, detectors = _summary(former), former and former.detectors
    if names is None:
        if former is None or former.is_pending:
            return True
        _give_back(former)
    elif names and former and former.is_automatic and not former.is_pending:
        _correct(former, names, shown, seen)
    elif shown is not None and former and _known(former) - shown - names:
        return False
    else:
        values = {"decided_at": timezone.now(), "detectors": detectors_of(component)}
        values |= {
            "known": known,
            "is_automatic": False,
            "note": "",
            "to_check": [],
            "doubts": [],
            "evaluated": "",
            "key": EDITIONS_SHOWN,
        }
        decision, _ = Decision.objects.update_or_create(component=component, defaults=values)
        decision.refusals.all().delete()
        decision.choices.all().delete()
        Choice.objects.bulk_create(
            Choice(decision=decision, vendor=vendor, product=product)
            for vendor, product in sorted(names)
        )
        lists = _Lists([decision])
        versions = sorted(lists.versions_of(decision))
        Refusal.objects.bulk_create(
            Refusal(decision=decision, vendor=name.vendor, product=name.product, versions=versions)
            for name in lists.author_names(decision)
            if shown and (name.vendor, name.product) in shown
        )
    if names is not None and not names and not component.includes:
        close_results(component)
    after = _summary(Decision.objects.get(component=component))
    changed = [key for key in after if before[key] != after[key]]
    if former is None:
        changed.remove("choice")
    if details := {key: [before[key], after[key]] for key in changed}:
        record(author, "NVD products chosen", component, details)
    elif names is not None:
        # The same products, for what changed since: somebody says that it is the same software.
        details = {"products": after["products"]}
        if detectors != detectors_of(component):
            details["new detectors"] = detectors_of(component)
        record(author, "NVD products confirmed", component, details)
    return True


def _known(decision):
    """What is chosen or waits for a decision."""
    chosen = {(row.vendor, row.product) for row in decision.choices.all()}
    return chosen | {(vendor, product) for vendor, product, _ in decision.to_check}


def _give_back(decision):
    """The worker evaluates everything again. The products stay until then, with their results."""
    decision.refusals.all().delete()
    decision.choices.update(is_automatic=True)
    decision.is_automatic, decision.to_check, decision.known = True, [], None
    decision.key = decision.evaluated = decision.note = ""
    decision.save()


def _correct(decision, names, shown, seen):
    """A person adds products to the automatic ones, or leaves some out."""
    rows = {(row.vendor, row.product): row for row in decision.choices.all()}
    waiting = {(vendor, product) for vendor, product, _ in decision.to_check}
    former = {(row.vendor, row.product) for row in decision.refusals.all()}
    left = rows.keys() | waiting | former
    left = (left if shown is None else left & shown) - names
    versions = {
        version for row in open_rows([decision.component_id]) if (version := version_of(row))
    }
    if seen is not None:
        versions = {version for version in versions if version[0] in seen}
    for vendor, product in left:
        if (vendor, product) in rows:
            rows[vendor, product].delete()
        if product:  # a whole vendor is never chosen automatically
            Refusal.objects.update_or_create(
                decision=decision,
                vendor=vendor,
                product=product,
                defaults={"versions": sorted(versions)},
            )
    for vendor, product in sorted(names - rows.keys()):
        Choice.objects.create(decision=decision, vendor=vendor, product=product)
    for vendor, product in names & former:
        decision.refusals.filter(vendor=vendor, product=product).delete()
    if names - rows.keys() or left & rows.keys():
        decision.decided_at = timezone.now()
    decision.to_check = [item for item in decision.to_check if tuple(item[:2]) not in left | names]
    decision.detectors = detectors_of(decision.component)
    decision.save()


def close_results(component):
    Result.objects.filter(checked__component=component, closed_at=None).update(
        closed_at=timezone.now(), closing_reason="No product is chosen for the component."
    )


def _summary(decision):
    """What the audit log says of a decision."""
    if decision is None:
        return {
            "products": label(None),
            "left out": "none",
            "left out for": "",
            "choice": "automatic",
        }
    products = label(decision.choices.all())
    if decision.is_automatic and products == "none":
        products = label(None)
    return {
        "products": products,
        "left out": label(decision.refusals.all()),
        "left out for": "; ".join(
            f"{refusal}: {', '.join(version for version, _ in refusal.versions)}"
            for refusal in decision.refusals.all()
        ),
        "choice": "automatic" if decision.is_automatic else "manual",
    }


def label(names):
    if names is None:
        return "not decided"
    return ", ".join(map(str, names)) or "none"
