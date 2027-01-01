"""Results of the comparison with the NVD, for the pages. "Not checked" is never "no CVE"."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cache
from itertools import chain
from typing import NamedTuple

from django.db.models import Count, TextField
from django.db.models.functions import Cast
from django.utils import timezone

from nvd import services as nvd
from nvd.models import State, Vulnerability
from nvd.rules import WARNING_AGE
from scores.rules import by_source, is_cvss_2

from . import automatic, failures, index
from .choices import cve_order, detectors_of, only_packages, to_decide, unused, unused_text
from .choices import waiting as waiting_of
from .compare import is_current, is_stopped
from .compare_names import chooser_of
from .included import names_in, text_of
from .installed import SYSTEM, is_concerned, is_supplier_uncertain, systems, version_of
from .models import CheckedVersion, Decision, Failure, Index, Result
from .verdict import AFFECTED, AUTHOR, REVIEW, details

MAX_AGE = timedelta(days=30)


@dataclass(frozen=True)
class Summary:
    """Same fields as vulns.rules.Summary for what the pages share: is_checked, reason, total."""

    is_checked: bool
    reason: str = ""
    affected: int = 0
    author: int = 0
    review: int = 0
    products: tuple = ()
    unlinked: int = 0
    unreadable: int = 0  # they can concern it: nothing can be said to be absent
    is_uncertain: bool = False  # its supplier may have ported the fix
    is_old: bool = False
    dated_at: object = None
    closed: int = 0
    is_nvd: bool = True
    to_decide: str = ""  # what a person has to decide
    included: str = ""  # code of other products: nothing can be said to be absent
    # Its own products were compared and nothing was found, but something is missing: `is_checked`
    # is then false. Never with only the code of other products.
    is_compared: bool = False
    # Marked by a person as not concerned: not in the numbers above. See exemptions.
    marked: int = 0
    marked_exploited: int = 0
    unverified: int = 0
    apart: int = 0  # of a kernel without a known package: neither. See exemptions.rules.is_apart

    @property
    def total(self):
        """With the marked ones and those apart: they are never displayed as "none found"."""
        return self.affected + self.author + self.review + self.marked + self.apart


def summaries(release, installations, others):
    """`others`: results of `vulns`, kept for the packages of the distributions."""
    rows = zip(installations, others, strict=True)
    return summaries_of([(release, row, other) for row, other in rows])


def summaries_of(items):
    """The same, for [(release, installation, result of `vulns`)] of any number of servers."""
    concerned = [is_concerned(release, row) for release, row, _ in items]
    keys = {row.component_id for (_, row, _), own in zip(items, concerned, strict=True) if own}
    context = _Context(keys) if keys else None
    return [
        context.summary(row, other.reason) if own else other
        for (_, row, other), own in zip(items, concerned, strict=True)
    ]


class _Context:
    """What is common to the installations of a page, read once."""

    def __init__(self, components):
        self.now = timezone.now()
        self.systems = systems(components)
        decisions = Decision.objects.filter(component__in=components)
        decisions = decisions.prefetch_related("choices", "component__detectors")
        decisions = decisions.select_related("component__product_match__product")
        self.decisions = {decision.component_id: decision for decision in decisions}
        # The lists of a person: a new name is not added, but nothing is "none found" either.
        manual = [key for key, row in self.decisions.items() if not row.is_automatic]
        self.new_names = waiting_of(manual) if manual else {}
        own = unused(row for row in self.decisions.values() if row.is_automatic)
        self.new_names |= {key: unused_text(names) for key, names in own.items()}
        self.packages = only_packages(self.decisions.values())
        self.serial = Index.objects.values_list("serial", flat=True).filter(pk=1).first() or 0
        rows = CheckedVersion.objects.filter(component__in=components)
        self.checked = {(row.component_id, row.version, row.is_partial): row for row in rows}
        failed = Failure.objects.filter(component__in=components)
        self.failed = set(failed.values_list("component", flat=True))
        self.is_stopped = is_stopped()
        self.counts, self.closed = {}, Counter()
        pks = [row.pk for row in rows]
        results = Result.objects.filter(checked__in=pks)
        for pk, kind, number in (
            results.filter(closed_at=None).values_list("checked", "kind").annotate(Count("pk"))
        ):
            self.counts.setdefault(pk, {})[kind] = number
        for pk, number in (
            results.exclude(closed_at=None).values_list("checked").annotate(Count("pk"))
        ):
            self.closed[pk] = number
        state = State.objects.first()
        self.covered_until = state and state.covered_until
        self.missing = nvd.missing_years()
        self.is_listed = index.is_complete()
        self.unlinked = index.unlinked() if self.decisions else 0
        self.unreadable = index.unreadable() if self.decisions else 0

    def summary(self, row, why_not_distribution):
        if row.component_id in self.systems:
            return Summary(False, SYSTEM)
        if self.covered_until is None:
            reason = "The complete import of the NVD is not finished."
            return Summary(False, f"{reason} {why_not_distribution}".strip())
        decision = self.decisions.get(row.component_id)
        has_failed = self.is_stopped or row.component_id in self.failed
        if decision is None or decision.is_pending:
            reason = "The products are being chosen: the worker does it in a few minutes."
            reason = failures.REASON if has_failed else reason
            return Summary(False, f"{reason} {why_not_distribution}".strip())
        choices, code = list(decision.choices.all()), text_of(decision)
        waiting = to_decide(decision) or self.new_names.get(row.component_id, "")
        if not choices and not decision.included:
            reason = "" if waiting else "No product of the NVD applies to this component."
            reason = failures.REASON if row.component_id in self.failed else reason
            reason = f"{reason} {self.packages.get(row.component_id, '')}".strip()
            return Summary(False, reason, to_decide=waiting, included=code)
        version = version_of(row)
        if version is None:
            reason = "The version cannot be compared."
            return Summary(False, reason, to_decide=waiting, included=code)
        checked = self.checked.get((row.component_id, *version))
        if checked is None:
            reason = "Not compared yet: the worker does it in a few minutes."
            reason = failures.REASON if has_failed else reason
            return Summary(False, reason, to_decide=waiting, included=code)
        counts = self.counts.get(checked.pk, {})
        why_again = self._why_again(decision, checked, version)
        reason = why_again or self._what_is_missing()
        if (reason or waiting or code) and not counts:
            return Summary(
                False,
                reason,
                closed=self.closed[checked.pk],
                to_decide=waiting,
                included=code,
                is_compared=bool(choices) and not why_again,
            )
        return Summary(
            True,
            reason,
            affected=counts.get(AFFECTED, 0),
            author=counts.get(AUTHOR, 0),
            review=counts.get(REVIEW, 0),
            products=tuple(map(str, choices)),
            unlinked=self.unlinked,
            unreadable=self.unreadable,
            is_uncertain=is_supplier_uncertain(row),
            is_old=self.now - self.covered_until > WARNING_AGE,
            dated_at=self.covered_until,
            closed=self.closed[checked.pk],
            to_decide=waiting,
            included=code,
        )

    def _why_again(self, decision, checked, version):
        """Why what was found is no longer an answer, or ""."""
        if decision.component_id in self.failed:
            return failures.REASON
        if decision.detectors != detectors_of(decision.component):
            return "The detectors changed: the products must be confirmed again."
        if not automatic.is_current(decision, version):
            return "Something changed: the products will be chosen again."
        if not self.is_listed or not is_current(checked, decision, self.serial):
            return "The data or the products changed: it will be compared again."
        if self.now - self.covered_until > MAX_AGE:
            return f"The data is more than {MAX_AGE.days} days old."
        return ""

    def _what_is_missing(self):
        return f"Years missing from the data: {', '.join(self.missing)}." if self.missing else ""


def results_of(row):
    """{kind or "closed": results} of an installation. See `describe` for those displayed."""
    sections = {AFFECTED: [], AUTHOR: [], REVIEW: [], "closed": []}
    version = version_of(row)
    decision = Decision.objects.filter(component=row.component_id).first()
    if version is None or decision is None:
        return sections
    key = {"component": row.component_id, "version": version[0], "is_partial": version[1]}
    results = Result.objects.filter(**{f"checked__{name}": key[name] for name in key})
    for result in sorted(results, key=lambda result: cve_order(result.cve), reverse=True):
        sections["closed" if result.closed_at else result.kind].append(result)
    return sections


def describe(row, results):
    """Add to these open results of an installation what was published about each CVE.

    Only for those of a page: a kernel has 20,000 of them, and each one takes about a millisecond.
    """
    version = version_of(row)
    decision = Decision.objects.filter(component=row.component_id).first()
    if version is None or decision is None:
        return
    cves = [result.cve for result in results]
    contents = dict(Vulnerability.objects.filter(cve__in=cves).values_list("cve", "content"))
    own = [(choice.vendor, choice.product) for choice in decision.choices.all()]
    chosen = chooser_of([*own, *names_in(decision)])
    for result in results:
        content = contents.get(result.cve)
        result.details = details(content, chosen, *version)
        scores = chain(*by_source((content or {}).get("scores", [])))
        # The version 2 comes last, whoever gives it: see scores.rules.counted.
        result.scores = sorted(scores, key=lambda score: is_cvss_2(score["version"]))


def fixed_in(installations, cve):
    """[the version of each one that has the fix of a CVE, or ""]: "" is "not determined".

    The versions of a product that a component contains are not those of the component.
    """
    content = Vulnerability.objects.filter(cve=cve).values_list("content", flat=True).first()
    components = {row.component_id for row in installations}
    decisions = Decision.objects.filter(component__in=components).prefetch_related("choices")
    own = {
        decision.component_id: [(item.vendor, item.product) for item in decision.choices.all()]
        for decision in decisions
    }
    return [
        details(content, chooser_of(own.get(row.component_id, [])), *version).fixed
        if (version := version_of(row))
        else ""
        for row in installations
    ]


class OpenResult(NamedTuple):
    """What is used of a result. There can be 200,000 of them: they are not models."""

    cve: str
    kind: str
    reason: str
    opened_at: datetime


def open_results(installations, cves=None):
    """[open results] of each installation, limited to these CVEs: see vulns.open_findings."""
    keys = [(row.component_id, *(version_of(row) or (None, False))) for row in installations]
    versions = CheckedVersion.objects.filter(component__in={key[0] for key in keys})
    asked = set(keys)
    names = {
        row.pk: key
        for row in versions
        if (key := (row.component_id, row.version, row.is_partial)) in asked
    }
    results = Result.objects.filter(checked__in=names, closed_at=None)
    if cves is not None:
        results = results.filter(cve__in=cves)
    # A comparison gives one date to all its results: each date is only converted once.
    date = cache(datetime.fromisoformat)
    found = {}
    results = results.annotate(opened=Cast("opened_at", TextField()))
    for checked, cve, kind, reason, opened in results.values_list(
        "checked_id", "cve", "kind", "reason", "opened"
    ):
        found.setdefault(names[checked], []).append(OpenResult(cve, kind, reason, date(opened)))
    return [found.get(key, []) for key in keys]
