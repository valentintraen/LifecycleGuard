from dataclasses import replace

from django.db import transaction
from django.utils import timezone

from audit.log import record
from catalog.models import Component
from jobs.models import Job

from .models import Import, ManualDate, Product, ProductMatch
from .rules import Suggester, is_stale
from .state import (
    EOAS,
    EOES,
    EOL,
    MAX_SUPPORTED_AGE,
    Dates,
    Phase,
    Source,
    cycle_of,
    evaluate,
    for_provider,
    segments,
    unknown,
)

UNDECIDED = "not decided"


def data_status():
    """Age of the data, displayed wherever it is used."""
    last = Import.objects.first()
    succeeded_at = last and last.succeeded_at
    jobs = Job.objects.filter(type=Job.Type.EOL_IMPORT)
    failure = jobs.exclude(finished_at=None).order_by("-finished_at").first()
    if failure and (
        failure.status == Job.Status.DONE or (last and failure.finished_at <= succeeded_at)
    ):
        failure = None
    # An import can succeed every day while the site publishes nothing new.
    dated_at = last and min(succeeded_at, last.generated_at)
    return {
        "succeeded_at": succeeded_at,
        "generated_at": last and last.generated_at,
        "dated_at": dated_at,
        "is_stale": is_stale(dated_at, timezone.now()),
        "is_expired": bool(last) and timezone.now() - dated_at > MAX_SUPPORTED_AGE,
        "failure": failure,
        "is_running": jobs.filter(status__in=Job.ACTIVE).exists(),
    }


def chosen_products():
    """See catalog.loader.CHOSEN_PRODUCTS. Not those whose dates only are used."""
    found = ProductMatch.objects.exclude(product=None).select_related("product", "component")
    found = found.prefetch_related("component__detectors")
    return {match.product.name for match in found if not _is_borrowed(match)}


def suggester():
    return Suggester(list(Product.objects.values_list("name", "label", "aliases", "identifiers")))


def targets_of(component):
    return [(detector.type, detector.target) for detector in component.detectors.all()]


def suggestions(source, component):
    return source.suggest(component.name, component.eol_hint, targets_of(component))


@transaction.atomic
def decide(author, component_pk, product, basis=EOL, only_if_undecided=False):
    """`product` is a Product, or None when no product applies.

    Return False if nothing was decided, because there is already a decision.
    """
    component = Component.objects.select_for_update(no_key=True).filter(pk=component_pk).first()
    if component is None:
        return False
    match = ProductMatch.objects.filter(component=component).select_related("product").first()
    if match and only_if_undecided:
        return False
    write(author, component, match, product, basis)
    return True


def write(author, component, match, product, basis=EOL, reason="", key="", is_automatic=False):
    """Save a decision with its audit entry. Call it with the component locked."""
    before = _name(match.product) if match else UNDECIDED
    after = UNDECIDED if product == UNDECIDED else _name(product)
    old_basis = match.basis if match and match.product else None
    new_basis = None if after in (UNDECIDED, "none") else basis
    details = {}
    if before != after:
        details["product"] = [before, after]
    if old_basis != new_basis and {old_basis, new_basis} != {None, EOL}:
        details["date"] = [old_basis or "none", new_basis or "none"]
    if product == UNDECIDED:
        if match:
            match.delete()
    else:
        values = {"product": product, "basis": new_basis or EOL, "reason": reason, "key": key}
        ProductMatch.objects.update_or_create(
            component=component, defaults={**values, "is_automatic": is_automatic}
        )
        if match and match.is_automatic != is_automatic:
            names = {True: "automatic", False: "manual"}
            details["choice"] = [names[match.is_automatic], names[is_automatic]]
    if details:
        if is_automatic and reason:
            details["reason"] = reason
        action = "EOL product chosen automatically" if is_automatic else "EOL product chosen"
        record(author, action, component, details)


def _name(product):
    return product.name if product else "none"


# What is logged about a version entered by a person: {name of the detail: field}
_DATES = {"released": "release_date", "date": "eol_date", "origin": "origin"}


def _details(before, after):
    """`before`, `after`: a ManualDate, or None. Only what changes."""
    pairs = {
        name: [getattr(item, field, None) or None for item in (before, after)]
        for name, field in _DATES.items()
    }
    return {
        name: [str(value or "none") for value in pair]
        for name, pair in pairs.items()
        if pair[0] != pair[1]
    }


@transaction.atomic
def enter_date(author, component, version, **dates):
    """A version with its dates, when endoflife.date does not know the component."""
    Component.objects.select_for_update(no_key=True).get(pk=component.pk)
    former = component.manual_dates.filter(version=version).first()
    new = ManualDate(component=component, version=version, **dates)
    changes = _details(former, new)
    if former and not changes:
        return
    values = dates | {"author": author.username, "entered_at": timezone.now()}
    ManualDate.objects.update_or_create(component=component, version=version, defaults=values)
    record(author, "EOL date entered", component, {"version": version} | changes)


@transaction.atomic
def remove_date(author, manual):
    details = {"version": manual.version} | _details(manual, None)
    record(author, "EOL date removed", manual.component, details)
    manual.delete()


# State of the versions of a server

# The systems a package of the distribution can follow.
SYSTEMS = {"debian", "ubuntu", "rhel", "rocky-linux", "almalinux", "centos", "centos-stream"}
SYSTEMS |= {"fedora", "oracle-linux", "amazon-linux"}


def states(installations):
    """[EolState] of the open installations of one server, in the same order."""
    context = Context({row.component_id for row in installations})
    system = context.system_of(installations)
    return [context.state(row, system) for row in installations]


class Context:
    """What is common to the installations of any number of servers, read once."""

    def __init__(self, components):
        self.now = timezone.now()
        self.matches = {
            match.component_id: match
            for match in ProductMatch.objects.filter(component__in=components)
            .select_related("product", "component")
            .prefetch_related("product__cycles", "component__detectors")
        }
        self.manual, self.projects, self.borrowed = {}, {}, {}
        for item in ManualDate.objects.filter(component__in=components):
            self.manual.setdefault(item.component_id, {})[item.version] = item

    def is_system(self, component):
        return is_system(self.matches.get(component))

    def system_of(self, installations):
        """(component, version) of the only system of a server.

        With two systems, nobody knows which one maintains the packages.
        """
        found = [row for row in installations if self.is_system(row.component_id)]
        return (found[0].component_id, found[0].version) if len(found) == 1 else None

    def project(self, component, version):
        key = component, version
        if key not in self.projects:
            dates = self.manual.get(component, {})
            match = self.matches.get(component)
            state = _project_state(version, match, dates, self.now)
            if state.latest and self._borrows(match):
                state = replace(state, is_borrowed=True)
            self.projects[key] = state
        return self.projects[key]

    def _borrows(self, match):
        if match.component_id not in self.borrowed:
            self.borrowed[match.component_id] = _is_borrowed(match)
        return self.borrowed[match.component_id]

    def state(self, row, system):
        """`system`: see system_of."""
        project = self.project(row.component_id, row.version)
        if self.is_system(row.component_id):
            return project
        followed, version = (self.project(*system), system[1]) if system else (None, "")
        return for_provider(_provider(row), project, followed, version)


def cycles_of(component):
    """[(name, EolState)] of the cycles of its product, in the order of the publication.

    Without a product, the versions entered by a person, the last one first.
    """
    match, now = ProductMatch.objects.filter(component=component).first(), timezone.now()
    if not match or not match.product:
        entered = {item.version: item for item in component.manual_dates.all()}
        names = sorted(entered, key=version_key, reverse=True)
        return [(name, _entered_state(entered[name], now)) for name in names]
    names = [cycle.name for cycle in match.product.cycles.all()]
    return [(name, _product_state(name, match, now)) for name in names]


def version_key(name):
    """3.9 is before 3.11."""
    return [
        (part.isdecimal(), int(part) if part.isdecimal() else 0, part) for part in segments(name)
    ]


def system_components():
    matches = ProductMatch.objects.filter(product__name__in=SYSTEMS)
    return set(matches.values_list("component", flat=True))


def waiting():
    """Installed components without a product, and with a version without an end: to decide.

    A version entered without its end is not enough: its state is unknown.
    """
    components = Component.objects.filter(is_active=True, product_match=None)
    installed = components.filter(installations__ended_at=None).exclude(installations=None)
    names = ["version", "ended_at", "server__decommissioned_at"]
    versions = set(installed.values_list("pk", *(f"installations__{name}" for name in names)))
    dates = {}
    for component, version in ManualDate.objects.exclude(eol_date=None).values_list(
        "component", "version"
    ):
        dates.setdefault(component, []).append(version)
    return {
        component
        for component, version, ended_at, decommissioned_at in versions
        if ended_at is None
        and decommissioned_at is None
        and cycle_of(version, dates.get(component, [])) is None
    }


def is_system(match):
    return bool(match and match.product and match.product.name in SYSTEMS)


def _provider(row):
    # The image of a project is published by the project.
    return "other" if row.origin == "docker" else row.provider


def _project_state(version, match, manual, now):
    if match and match.product:
        return _product_state(version, match, now)
    if manual:
        name = cycle_of(version, manual)
        if name is None:
            return unknown("No date was entered for this version.")
        return _entered_state(manual[name], now)
    if match:
        return unknown("No product of endoflife.date applies, and no date was entered.")
    return unknown("To decide: no product of endoflife.date is certain for this component.")


def _entered_state(item, now):
    source = Source("", item.entered_at, is_manual=True, author=item.author, origin=item.origin)
    if item.eol_date is None:
        state = unknown("This version was entered without its end of life.", source=source)
    else:
        state = evaluate(Dates(source, {EOL: Phase("", None, item.eol_date)}), EOL, now)
    return replace(state, release_date=item.release_date)


def _is_borrowed(match):
    """The component is not this product: xtrabackup has the dates of mysql, not its versions."""
    product, component = match.product, match.component
    source = Suggester([(product.name, product.label, product.aliases, product.identifiers)])
    return not source.names_it(product.name, component.name, targets_of(component))


def _product_state(version, match, now):
    product = match.product
    source = Source(product.label, product.confirmed_at, product.published_at)
    cycles = {cycle.name: cycle for cycle in product.cycles.all()}
    name = cycle_of(version, cycles)
    if name is None:
        return unknown("This version is not in the published cycles.", source=source)
    cycle = cycles[name]
    state = evaluate(Dates(source, phases(product, cycle)), match.basis, now)
    return replace(
        state,
        project=product.label,
        cycle=name,
        latest=cycle.latest,
        latest_date=cycle.latest_date,
        latest_source=state.source,
        release_date=cycle.release_date,
    )


def phases(product, cycle):
    """The supports that the product publishes for a cycle."""
    found = {EOL: Phase(product.labels.get(EOL, ""), cycle.is_eol, cycle.eol_date)}
    for key, has_ended, day in (
        (EOAS, cycle.is_eoas, cycle.eoas_date),
        (EOES, cycle.is_eoes, cycle.eoes_date),
    ):
        if has_ended is not None or day is not None:
            found[key] = Phase(product.labels.get(key, ""), has_ended, day)
    return found
