"""Decisions about the CVEs that do not concern a version, added to the results when displayed."""

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, replace
from typing import NamedTuple

from django.db import transaction
from django.utils import timezone

from accounts import scope
from audit.log import record
from catalog.models import Component
from inventory.models import Server, ServerTag, Tag
from matching import services as matching
from matching.choices import cve_order
from matching.models import Choice
from matching.verdict import is_vague, lasting_reason
from scores import services as scores
from scores.rules import LABELS as PRIORITIES
from scores.rules import NOT_SCORED, URGENT, Priority
from vulns import services as vulns

from .models import Exemption
from .rules import (
    LINUX,
    NVD,
    covers,
    is_apart,
    is_minor,
    is_unlinked_kernel,
    may_still_be,
    question,
    refusal,
    source_label,
    target_of,
)

# Through the relation: `collect` displays the marks, and must not be imported here.
Installation = Exemption._meta.get_field("installations").related_model


# What is found now


class Found(NamedTuple):
    """An open CVE of a version. A tuple: a page creates 200,000 of them with a few kernels."""

    field: str  # number of the summary where it is counted
    state: list
    is_exploited: bool | None  # None: not known
    priority: Priority
    row: object  # the result or the finding
    is_apart: bool = False  # not in the numbers: see rules.is_apart

    @property
    def label(self):
        return LABELS[self.field]

    @property
    def labels(self):
        """With the opinion of the distribution, when the CVE is open in spite of it."""
        return [self.label, *([UNIMPORTANT] if self.is_unimportant else [])]

    @property
    def is_unimportant(self):
        """Known to be exploited, but unimportant for the distribution: see rules.is_minor."""
        return self.field != "minor" and getattr(self.row, "is_minor", False)


LABELS = {
    "affected": "Affected",
    "author": "Affected, according to its author",
    "review": "To review",
    "fixed": "Fixed by an update",
    "unfixed": "Without a fix",
    "undetermined": "Undetermined",
    "minor": "Unimportant",
}
UNIMPORTANT = "Unimportant for the distribution"


def _found(items, cves=None):
    """[{CVE: Found}] of [(release, installation, target)], limited to these CVEs."""
    from_nvd = [row for _, row, target in items if target and target.source == NVD]
    others = [(release, row) for release, row, target in items if target and target.source != NVD]
    results = iter(matching.open_results(from_nvd, cves) if from_nvd else [])
    findings = iter(vulns.open_findings(others, cves) if others else [])
    rows = []
    for _, _, target in items:
        if target is None:
            rows.append([])
        elif target.source == NVD:
            rows.append([(row, [row.kind, lasting_reason(row.reason)]) for row in next(results)])
        else:
            rows.append([(row, _state(row)) for row in next(findings)])
    known = {row.cve for own in rows for row, _ in own}
    is_exploited, priority = scores.read(known)
    apart = {cve for cve in known if is_apart(priority[cve], is_exploited.get(cve))}
    kernels, found = _kernels([row for _, row, target in items if target]), []
    for (_, installation, _), own in zip(items, rows, strict=True):
        away = apart if installation in kernels else ()
        found.append(
            {
                cve: Found(
                    _field(row, is_exploited.get(cve)),
                    state,
                    is_exploited.get(cve),
                    priority[cve],
                    row,
                    cve in away,
                )
                for row, state in own
                for cve in (row.cve,)
            }
        )
    return found


def _kernels(rows):
    """Those of these installations whose CVEs are perhaps fixed by the distribution."""
    rows = [row for row in rows if is_unlinked_kernel(row)]
    if not rows:
        return []
    vendor, products = LINUX
    chosen = Choice.objects.filter(vendor=vendor, product__in=products)
    chosen = chosen.filter(decision__component__in={row.component_id for row in rows})
    components = set(chosen.values_list("decision__component", flat=True))
    return [row for row in rows if row.component_id in components]


def _field(row, is_exploited):
    if is_minor(getattr(row, "is_minor", False), is_exploited):
        return "minor"
    return "unfixed" if row.kind == "open" else row.kind


def _state(row):
    """What a mark was decided for: see rules.question."""
    return [row.kind, row.fixed_version, "unimportant" if row.is_minor else ""]


def _question(mark, found):
    now = found.get(mark.cve)
    return question(
        mark.state,
        now and now.state,
        mark.was_exploited,
        now and now.is_exploited,
        mark.was_urgent,
        now and now.priority.is_urgent,
    )


def _valid(marks, found, tags=()):
    """Marks that hide a CVE: the others are questioned, or their CVE is not found now.

    `tags`: those of the server. See tags_in_marks for the marks that do not concern every server.
    """
    return [
        mark
        for mark in marks
        if mark.cve in found and covers(mark.tags, tags) and not _question(mark, found)
    ]


def tags_in_marks(components):
    """{component key: {keys of the tags}} of the marks that only concern some servers."""
    marks = Exemption.objects.filter(component__in=components, closed_at=None)
    found = {}
    for component, tags in marks.exclude(tags=None).values_list("component", "tags"):
        found.setdefault(component, set()).update(tags)
    return found


def _add_tags(rows, marks):
    """`mark_tags` of installations: the tags of their server. `marks`: active ones.

    The rows of `dashboards.fleet` stand for several servers, and already have it. Without any mark
    limited to tags, nothing is read, and nothing is kept: other marks can need them later.
    """
    rows = [row for row in rows if not hasattr(row, "mark_tags")]
    if not rows or all(mark.tags is None for own in marks.values() for mark in own):
        return
    found = {}
    links = ServerTag.objects.filter(server__in={row.server_id for row in rows})
    for server, tag in links.values_list("server", "tag"):
        found.setdefault(server, set()).add(tag)
    for row in rows:
        row.mark_tags = frozenset(found.get(row.server_id, ()))


def _tags(row):
    return getattr(row, "mark_tags", frozenset())


def _active(components):
    """{Target: active marks}"""
    marks = {}
    for mark in Exemption.objects.filter(component__in=components, closed_at=None):
        marks.setdefault(mark.target, []).append(mark)
    return marks


def verified_of(marks):
    """{(mark, installation)}, keys, displayed to the author at the decision (CVE-13)."""
    links = Exemption.installations.through.objects.filter(exemption__in=marks)
    if scope.is_limited():
        links = links.filter(installation__in=Installation.objects.all())
    return set(links.values_list("exemption", "installation"))


def installations_of(target):
    rows = Installation.objects.filter(
        component=target.component_id,
        origin=target.origin,
        full_version=target.version,
        ended_at=None,
    )
    rows = rows.select_related("server").order_by("server__name")
    return [row for row in rows if target_of(row.server.release, row) == target]


# Display


def summaries(release, installations, results):
    """The marked CVEs, and those of `is_apart`, have their own numbers. They are never removed."""
    results = _with_apart(release, installations, results)
    results = _with_exploited(release, installations, results)
    marks = _active({row.component_id for row in installations})
    if not marks:
        return results
    items = [(release, row, target_of(release, row)) for row in installations]
    items = [item if item[2] in marks else (*item[:2], None) for item in items]
    found = _found(items, {mark.cve for rows in marks.values() for mark in rows})
    verified = verified_of([mark.pk for rows in marks.values() for mark in rows])
    _add_tags(installations, marks)
    return [
        _without(result, _valid(marks.get(target, []), own, _tags(row)), own, row, verified)
        if result.is_checked
        else result
        for result, (_, row, target), own in zip(results, items, found, strict=True)
    ]


def _with_apart(release, installations, results):
    kernels = _kernels(installations)
    rows = [
        (position, (release, row, target_of(release, row)))
        for position, (row, result) in enumerate(zip(installations, results, strict=True))
        if result.is_checked and result.is_nvd and row in kernels
    ]
    results = list(results)
    if rows:
        found = sorted_cves([item for _, item in rows])
        for (position, _), (_, _, _, apart) in zip(rows, found, strict=True):
            results[position] = _less(
                results[position], (item.field for item in apart.values()), apart=len(apart)
            )
    return results


def _with_exploited(release, installations, results):
    """Those that a distribution considers unimportant, but that attackers use, are open."""
    rows = [
        (position, (release, row, target_of(release, row)))
        for position, (row, result) in enumerate(zip(installations, results, strict=True))
        if result.is_checked and not result.is_nvd and result.minor
    ]
    results = list(results)
    if rows:
        for (position, _), own in zip(rows, _found([item for _, item in rows]), strict=True):
            fields = Counter(item.field for item in own.values() if item.is_unimportant)
            result = results[position]
            numbers = {field: getattr(result, field) + number for field, number in fields.items()}
            numbers["is_unsure"] = is_unsure(item for item in own.values() if item.field == "minor")
            results[position] = replace(result, minor=result.minor - fields.total(), **numbers)
    return results


def is_unsure(minor):
    """Is one of these unimportant CVEs perhaps exploited? The NVD does not have it, or it could
    not be read: it would then be open."""
    return any(item.is_exploited is None for item in minor)


def _less(result, fields, **numbers):
    """`result` without what is counted in these fields, and with these numbers."""
    for field, number in Counter(fields).items():
        numbers[field] = max(0, getattr(result, field) - number)
    return replace(result, **numbers)


def counts(release, installations, results):
    """The numbers of the open CVEs of each installation, by priority."""
    items = [
        (release, row, target_of(release, row) if result.is_checked else None)
        for row, result in zip(installations, results, strict=True)
    ]
    return [numbers(own.values()) for own in open_cves(items)]


def of_cve(items, cve):
    """[(Found, active mark or None) or None] of one CVE, for each item: nothing is left out."""
    marks, rows = _active({row.component_id for _, row, _ in items}), []
    _add_tags([row for _, row, _ in items], marks)
    for own, (_, row, target) in zip(_found(items, {cve}), items, strict=True):
        valid = {mark.cve: mark for mark in _valid(marks.get(target, []), own, _tags(row))}
        rows.append((own[cve], valid.get(cve)) if cve in own else None)
    return rows


def numbers(found):
    """[(label, number, is urgent)] of these CVEs."""
    return numbers_of(Counter(item.priority.level for item in found))


def numbers_of(levels):
    """The same, from the Counter of the levels."""
    return [
        (label, levels[level], level == URGENT)
        for level, label in PRIORITIES.items()
        if levels[level]
    ]


def open_cves(items):
    """[{CVE: Found}] of [(release, installation, target)]: what is counted everywhere.

    Neither the marked ones, nor those that the distribution considers unimportant and that are not
    known to be exploited, nor those of a kernel without a known package that are counted apart.
    """
    return [own[0] for own in sorted_cves(items)]


def sorted_cves(items):
    """[(open, marked as not concerned, unimportant, counted apart)], each one {CVE: Found}."""
    marks, rows = _active({row.component_id for _, row, _ in items}), []
    _add_tags([row for _, row, _ in items], marks)
    for own, (_, row, target) in zip(_found(items), items, strict=True):
        hidden = {mark.cve for mark in _valid(marks.get(target, []), own, _tags(row))}
        found = {}, {}, {}, {}
        for cve, item in own.items():
            place = (
                1 if cve in hidden else 2 if item.field == "minor" else 3 if item.is_apart else 0
            )
            found[place][cve] = item
        rows.append(found)
    return rows


def _without(result, marks, found, row, verified):
    if not marks:
        return result
    return _less(
        result,
        (found[mark.cve].field for mark in marks),
        marked=len(marks),
        marked_exploited=sum(bool(found[mark.cve].is_exploited) for mark in marks),
        unverified=sum((mark.pk, row.pk) not in verified for mark in marks),
    )


def details(release, row, sections):
    """Take the marked CVEs out of the sections, and tell what was decided about the others.

    `counts`: the numbers of the open CVEs, as `counts` gives them.
    """
    target = target_of(release, row)
    [found] = _found([(release, row, target)])
    marks = list(Exemption.objects.filter(component=row.component_id))
    _add_tags([row], {None: marks})
    # A decision about other servers says nothing here.
    marks = [mark for mark in marks if covers(mark.tags, _tags(row))]
    if scope.is_limited():
        # What a version of another server was called is not told either.
        seen = {mark for mark, _ in verified_of([mark.pk for mark in marks])}
        marks = [mark for mark in marks if mark.pk in seen or mark.target == target]
    own = [mark for mark in marks if mark.target == target]
    active = [mark for mark in own if mark.closed_at is None]
    valid = _valid(active, found, _tags(row))
    hidden = {mark.cve for mark in valid}
    for mark in active:
        mark.closing_reason = _question(mark, found)  # displayed before the worker saves it
    for item in list(sections.get("minor", ())):
        if item.cve in found and found[item.cve].is_unimportant:
            sections["minor"].remove(item)
            sections[item.kind].append(item)
            item.opinion = UNIMPORTANT
    last = {}
    for mark in reversed(marks):
        last[mark.cve] = mark
    for name in sections.keys() - {"closed"}:
        sections[name] = [item for item in sections[name] if item.cve not in hidden]
        for item in sections[name]:
            item.exploited = item.cve in found and found[item.cve].is_exploited
            item.is_exploited_unknown = item.exploited is None
            item.priority = found[item.cve].priority if item.cve in found else NOT_SCORED
            item.former = last.get(item.cve)
        sections[name].sort(key=lambda item: cve_order(item.cve), reverse=True)
        # Those that attackers use come first, as in the list of all the CVEs. The sort is
        # stable: then the most recent CVE comes first in each priority.
        sections[name].sort(
            key=lambda item: (item.priority.order, not item.exploited, is_vague(item))
        )
    if any(item.is_apart for item in found.values()):
        apart, names = [], [name for name in sections if name != "closed"]
        for name in names:
            rows = sections[name]
            apart += [item for item in rows if item.cve in found and found[item.cve].is_apart]
            sections[name] = [
                item for item in rows if item.cve not in found or not found[item.cve].is_apart
            ]
        for item in apart:
            item.label = found[item.cve].label
        apart.sort(key=lambda item: cve_order(item.cve), reverse=True)
        apart.sort(key=lambda item: (item.priority.order, is_vague(item)))
        sections["apart"] = apart
    verified = verified_of([mark.pk for mark in valid])
    everywhere = installations_of(target) if valid else []
    _add_tags(everywhere, {None: valid})
    for mark in valid:
        mark.found = found[mark.cve]
        mark.unverified = [
            other.server
            for other in everywhere
            if (mark.pk, other.pk) not in verified and covers(mark.tags, _tags(other))
        ]
    is_open = {
        cve: item.field != "minor" and not item.is_apart and cve not in hidden
        for cve, item in found.items()
    }
    return {
        "counts": numbers(item for cve, item in found.items() if is_open[cve]),
        "review_reasons": Counter(item.reason for item in sections.get("review", ())).most_common(),
        "exploited": [cve for cve in found if found[cve].is_exploited and cve not in hidden],
        "marks": sorted(valid, key=lambda mark: cve_order(mark.cve), reverse=True),
        "idle_marks": [mark for mark in active if mark.cve not in found],
        "former_marks": [mark for mark in own if mark.closed_at or mark.closing_reason],
    }


# Decision


@dataclass(frozen=True)
class Selection:
    """What a person confirms: CVEs, version and servers."""

    target: object
    found: dict  # {CVE: Found}
    installations: list
    refusal: str = ""

    @property
    def source_label(self):
        return source_label(self.target.source)

    @property
    def seen(self):
        """Changes with what is displayed: nothing else than what was read is confirmed."""
        found = {
            cve: [item.state, item.is_exploited, item.priority.label]
            for cve, item in self.found.items()
        }
        rows = [row.pk for row in self.installations]
        text = json.dumps([vars(self.target), found, rows], sort_keys=True)
        return hashlib.sha256(text.encode()).hexdigest()


HIDDEN_SERVERS = "This version is also on servers that you cannot see: ask an admin to decide."


def sees_all(target, mark=None):
    """Can this person see every server concerned by the decision? With `mark`: by this mark."""
    with scope.everything():
        rows = installations_of(target)
        _add_tags(rows, {None: [mark] if mark else []})
    keys = {row.server_id for row in rows if mark is None or covers(mark.tags, _tags(row))}
    return Server.objects.filter(pk__in=keys).count() == len(keys)


def covered_by(mark):
    """The installations that a mark concerns, among those that this person can see."""
    rows = installations_of(mark.target)
    _add_tags(rows, {None: [mark]})
    return [row for row in rows if covers(mark.tags, _tags(row))]


def select(row, cves):
    """The Selection of these CVEs of an installation, with the reason of a refusal."""
    release, cves = row.server.release, sorted(set(cves))
    target = target_of(release, row)
    [found] = _found([(release, row, target)], cves)
    [result] = vulns.summaries(release, [row])
    [result] = matching.summaries(release, [row], [result])
    marks = _active([row.component_id])
    _add_tags([row], marks)
    hidden = {mark.cve for mark in _valid(marks.get(target, []), found, _tags(row))}
    found = {cve: found[cve] for cve in cves if cve in found and cve not in hidden}
    why = refusal(cves, {cve for cve, item in found.items() if item.is_exploited})
    if not why and (not result.is_checked or len(found) != len(cves)):
        why = "A selected CVE is not open for this version, or no longer: select again."
    if not why and row.server.decommissioned_at:
        why = "This server is decommissioned: decide from a server in service."
    if not why and not sees_all(target):
        why = HIDDEN_SERVERS
    return Selection(target, found, installations_of(target) if target else [], why)


@transaction.atomic
def mark(author, row, cves, reason, seen):
    """Return the Selection and whether it was saved: not if it changed since it was displayed."""
    # Two decisions about a component wait for each other, and for a collection.
    component = Component.objects.select_for_update(no_key=True).get(pk=row.component_id)
    selection = select(row, cves)
    if selection.refusal or seen != selection.seen:
        return selection, False
    target, now = selection.target, timezone.now()
    # Still active, they are questioned: the worker did not save it yet.
    former = _active([component.pk]).get(target, [])
    _close(
        [
            (item, Exemption.Closing.QUESTIONED, why)
            if (why := _question(item, selection.found))
            # Still valid, but only for the servers of its author.
            else (item, Exemption.Closing.REPLACED, "Replaced by a decision for more servers.")
            for item in former
            if item.cve in selection.found
        ]
    )
    marks = Exemption.objects.bulk_create(
        Exemption(
            **vars(target),
            cve=cve,
            reason=reason,
            state=found.state,
            was_exploited=found.is_exploited,
            was_urgent=found.priority.is_urgent,
            tags=None if (tags := scope.current()) is None else sorted(tags),
            author=author,
            author_name=author.get_username(),
            created_at=now,
        )
        for cve, found in selection.found.items()
    )
    link = Exemption.installations.through
    link.objects.bulk_create(
        link(exemption=item, installation=other)
        for item in marks
        for other in selection.installations
    )
    servers = ", ".join(other.server.name for other in selection.installations)
    values = _audited(marks) | {"servers": servers}
    record(author, "CVEs marked as not concerned", component, values)
    return selection, True


def _names_of(tags):
    with scope.everything():
        names = Tag.objects.filter(pk__in=tags).values_list("name", flat=True)
        return ", ".join(names) or "none left"


def _audited(marks):
    """`marks`: of the same target, with the same reason."""
    first = marks[0]
    return {
        "version": first.version,
        **({} if first.tags is None else {"tags": _names_of(first.tags)}),
        "source": first.source_label,
        "CVEs": ", ".join(mark.cve for mark in sorted(marks, key=lambda mark: cve_order(mark.cve))),
        "reason": first.reason,
    }


@transaction.atomic
def undo(author, pk):
    """Return False if the mark is already closed, or concerns a server that is not visible."""
    item = Exemption.objects.select_for_update(of=["self"]).select_related("component").get(pk=pk)
    if item.closed_at or not sees_all(item.target, item):
        return False
    item.closed_at, item.closing = timezone.now(), Exemption.Closing.UNDONE
    item.closing_reason = f"Undone by {author.get_username()}."
    item.save(update_fields=["closed_at", "closing", "closing_reason"])
    record(author, "mark as not concerned undone", item.component, _audited([item]))
    return True


def deleted_with(obj):
    """The marks disappear with their component: the audit log keeps what each one said.

    The words "as not concerned" keep these entries. The names of the authors are not in the
    details, where they could not be replaced: they are those of the entries of the marks.
    """
    if not isinstance(obj, Component):
        return []
    marks = Exemption.objects.filter(component=obj)
    cves = sorted(set(marks.values_list("cve", flat=True)), key=cve_order)
    if not cves:
        return []
    active = marks.filter(closed_at=None).count()
    details = {"active": active, "ended": marks.count() - active, "CVEs": ", ".join(cves)}
    groups = {}
    for mark in marks.order_by("pk"):
        state = "Active"
        if mark.closed_at:
            state = f"{mark.get_closing_display()}, {mark.closed_at:%Y-%m-%d}"
        tags = None if mark.tags is None else tuple(sorted(mark.tags))
        key = mark.target, tags, mark.reason, f"{mark.created_at:%Y-%m-%d}", state
        groups.setdefault(key, []).append(mark)
    action = "marks as not concerned deleted with their component"
    return [
        (action, details),
        *(
            (action, _audited(own) | {"marked on": day, "state": state})
            for (*_, day, state), own in groups.items()
        ),
    ]


# Worker


def review():
    """Close the marks whose version is gone, and those that need a new decision."""
    marks = list(Exemption.objects.filter(closed_at=None))
    if not marks:
        return
    rows = Installation.objects.filter(
        ended_at=None,
        component__in={mark.component_id for mark in marks},
        full_version__in={mark.version for mark in marks},
    )
    by_version = {}
    for row in rows.select_related("server"):
        key = row.component_id, row.origin, row.full_version
        by_version.setdefault(key, []).append(row)
    examples, ended = {}, []
    for target in {mark.target for mark in marks}:
        same = by_version.get((target.component_id, target.origin, target.version), [])
        if not any(may_still_be(target, row.server.release, row) for row in same):
            ended.append(target)
        for row in same:
            if target_of(row.server.release, row) == target:
                examples[target] = (row.server.release, row, target)
    found = _found(list(examples.values()), {mark.cve for mark in marks})
    found = dict(zip(examples, found, strict=True))
    closed = []
    for item in marks:
        if item.target in ended:
            why = "No server has this version any more."
            closed.append((item, Exemption.Closing.ENDED, why))
        elif why := _question(item, found.get(item.target, {})):
            closed.append((item, Exemption.Closing.QUESTIONED, why))
    if closed:
        _close(closed)


@transaction.atomic
def _close(closed):
    """`closed`: [(mark, closing, why)]. One audit entry for the marks that share everything."""
    pks = [item.pk for item, _, _ in closed]
    locked = Exemption.objects.select_for_update().order_by("pk").filter(pk__in=pks, closed_at=None)
    open_pks = set(locked.values_list("pk", flat=True))
    groups, now = {}, timezone.now()
    for item, closing, why in closed:
        if item.pk in open_pks:
            groups.setdefault((item.target, item.reason, closing, why), []).append(item)
    for (_, _, closing, why), items in groups.items():
        Exemption.objects.filter(pk__in=[item.pk for item in items]).update(
            closed_at=now, closing=closing, closing_reason=why
        )
        values = _audited(items) | {"why": why}
        record(None, f"mark as not concerned {closing}", items[0].component, values)
