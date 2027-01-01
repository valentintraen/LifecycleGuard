"""Comparison of the installed versions with the CVEs of their products. Only the worker runs it."""

from datetime import timedelta
from itertools import takewhile
from time import monotonic

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from jobs.models import Job
from jobs.services import enqueue_alone, ensure_running
from jobs.times import retry_delay
from nvd.feed import REJECTED
from nvd.models import State, Vulnerability
from nvd.services import lock

from . import automatic, failures, index
from .choices import packages_of as packages_of_software
from .compare_names import chooser_of, is_about, packages_named
from .included import names_in, packages_in, packages_of_part
from .installed import versions_by_component
from .models import CheckedVersion, Decision, Index, Listing, Name, Result
from .verdict import NOT_AFFECTED, REVIEW, RULES, Verdict, assess, names_of, packages_of

# The job stops by itself long before jobs.services.MAX_DURATION. What is left is for the next one.
SECONDS = 120
CHUNK = 500
# The code of a package, such as npm in Node.js, can be the one that has the fault.
PACKAGE = "Published for a package of this software, or for code inside it: {name}."
LONGEST_WAIT = timedelta(hours=1)


def request():
    """Called often by the worker: request a comparison when something changed."""
    if State.objects.filter(is_active=True).exists():
        return  # during a complete import, it would start again after each file
    if Job.objects.filter(type=Job.Type.NVD_COMPARE, status__in=Job.ACTIVE).exists():
        return
    if not State.objects.exists() or is_stopped():
        return
    if (
        not index.is_complete()
        or automatic.is_needed()
        or next(_pending(), None)
        or failures.are_due()
    ):
        enqueue_alone(None, Job.Type.NVD_COMPARE)


def _last_failures():
    """Dates of the last jobs, when they failed as a whole: the database, for example."""
    ended = Job.objects.filter(type=Job.Type.NVD_COMPARE).exclude(status__in=Job.ACTIVE)
    last = ended.order_by("-pk").values_list("status", "finished_at")[:5]
    return [date for _, date in takewhile(lambda job: job[0] != Job.Status.DONE, last)]


def is_stopped():
    """The last jobs failed as a whole, and the next one waits: one hour at most, for everything."""
    dates = _last_failures()
    return bool(dates) and timezone.now() < dates[0] + min(retry_delay(len(dates)), LONGEST_WAIT)


def try_again():
    """The worker starts: what failed does not wait any more."""
    failures.try_again()
    if _last_failures():
        enqueue_alone(None, Job.Type.NVD_COMPARE)


def _pending():
    """Yield (decision, version, is partial) of what was not compared with the last data."""
    decisions = {
        decision.component_id: decision
        for decision in Decision.objects.filter(~Q(included=[]) | Q(choices__isnull=False))
        .exclude(component__in=failures.waiting())
        .select_related("component")
        .prefetch_related("choices", "component__detectors")
        .distinct()
    }
    if not decisions:
        return
    serial = Index.objects.values_list("serial", flat=True).get(pk=1)
    current = {
        (row.component_id, row.version, row.is_partial): row
        for row in CheckedVersion.objects.filter(component__in=decisions, serial__gte=serial)
    }
    for component, versions in versions_by_component(decisions).items():
        decision = decisions[component]
        for version, is_partial in sorted(versions):
            row = current.get((component, version, is_partial))
            if row is None or not is_current(row, decision, serial):
                yield decision, version, is_partial


def is_current(checked, decision, serial):
    return (
        checked.serial >= serial
        and checked.rules == RULES
        and checked.decided_at == decision.decided_at
        and checked.includes == decision.included
        and packages_of_software(decision) <= set(checked.packages)
    )


def run(job):
    """Handler of the job."""
    end = monotonic() + SECONDS
    if not index.is_complete() and not index.build(lock, SECONDS):
        return Job.Status.DONE, "The names of the products are being listed: it will continue."
    failed = set()
    message = _run(job, end, failed)
    if failed:
        message += f" Components stopped by an error: {len(failed)}."
    return Job.Status.DONE, message, failures.as_unknown(failed)


def _run(job, end, failed):
    """`failed`: see failures.attempt."""
    done, skipped = 0, failures.waiting()
    if Index.objects.exists():
        if not automatic.run(job, end, failed):
            return "The products are being chosen: it will continue."
        for decision, version, is_partial in list(_pending()):
            if monotonic() > end:
                return f"Versions compared: {done}. It will continue."
            args = job, decision.pk, version, is_partial
            done += failures.attempt(failed, decision.component_id, _compare_one, *args) or 0
    failures.clear(failed, skipped)
    return f"Versions compared: {done}."


@transaction.atomic
def _compare_one(job, *args):
    is_done = _compare(*args)
    ensure_running(job)
    return is_done


def _compare(decision_pk, version, is_partial):
    """Return False if the decision changed meanwhile: it will be compared later."""
    decision = Decision.objects.select_for_update().filter(pk=decision_pk).first()
    choices = list(decision.choices.all()) if decision else []
    if decision is None or not (choices or decision.included):
        return False
    now = timezone.now()
    # Read first: what is saved during the comparison is compared again the next time.
    serial = Index.objects.values_list("serial", flat=True).get(pk=1)
    key = {"component_id": decision.component_id, "version": version, "is_partial": is_partial}
    checked = CheckedVersion.objects.filter(**key).first()
    vendors = [row.vendor for row in choices if not row.product]
    products = Name.objects.filter(vendor__in=vendors).values_list("product", flat=True)
    packages = packages_of_software(decision) | packages_named(products)
    is_complete = checked is None or not is_current(checked, decision, checked.serial)
    is_complete = is_complete or packages != set(checked.packages)
    since = 0 if is_complete else checked.serial
    is_new_choice = checked is not None and checked.decided_at != decision.decided_at
    values = {"serial": serial, "rules": RULES, "decided_at": decision.decided_at}
    values |= {"compared_at": now, "includes": decision.included, "packages": sorted(packages)}
    checked, _ = CheckedVersion.objects.update_or_create(**key, defaults=values)

    known = {row.cve: row for row in checked.results.filter(closed_at=None)}
    parts = decision.included
    names = [(row.vendor, row.product) for row in choices]
    all_packages = packages | packages_in(decision)
    is_named = index.named_by([*names, *names_in(decision)], all_packages)
    named = Listing.objects.filter(is_named, serial__gt=since)
    cves = set(named.values_list("cve", flat=True))
    if is_complete:
        cves |= known.keys()
    else:
        changed = Listing.objects.filter(cve__in=known, serial__gt=since)
        cves |= set(changed.values_list("cve", flat=True))
    _write(checked, known, cves, (names, packages), parts, is_new_choice, now)
    return True


def _verdict(row, checked, names, parts):
    """`names`: (chosen names, packages). `parts`: Decision.included.

    Nobody published if this included code is affected: it is to review.
    """
    names, packages = names
    chosen = chooser_of(names)
    verdict = assess(row.content, checked.version, chosen, checked.is_partial)
    if verdict.kind != NOT_AFFECTED:
        return verdict
    if package := _package(row, names, packages):
        return Verdict(REVIEW, PACKAGE.format(name=package))
    for part in parts:
        is_chosen = chooser_of(part["names"])
        if not is_about(row.description, part["about"]):
            continue
        reason = f"CVE of {part['of'][:150]}, whose code is included in this software"
        if _package(row, part["names"], packages_of_part(part)):
            return Verdict(REVIEW, f"{reason}. The version of this code is not known.")
        if not _names(row, is_chosen):
            continue
        if not part["has_same_versions"]:
            return Verdict(REVIEW, f"{reason}. The version of this code is not known.")
        if assess(row.content, checked.version, is_chosen, checked.is_partial).kind != NOT_AFFECTED:
            return Verdict(REVIEW, f"{reason}.")
    return verdict


def _package(row, names, packages):
    """The one of these packages that a CVE names, when it does not name the products, or "".

    Its versions are those of a distribution, and its "not affected" is about its own build.
    """
    if row.content is None or _names(row, chooser_of(names)):
        return ""
    found = packages_of(row.content)
    return next((found[name] for name in sorted(packages) if name in found), "")


def _names(row, is_chosen):
    """Does the CVE name one of these products? What cannot be read can."""
    if row.content is None:
        return True
    try:
        names, _ = names_of(row.content)
    except (ValueError, KeyError, TypeError, AttributeError):
        return True
    return any(map(is_chosen, names))


def _write(checked, known, cves, names, parts, is_new_choice, now):
    changed, created, cves = [], [], sorted(cves)
    for start in range(0, len(cves), CHUNK):
        rows = Vulnerability.objects.filter(cve__in=cves[start : start + CHUNK])
        for row in rows.only("cve", "status", "content", "description"):
            result, closing = known.get(row.cve), ""
            if row.status == REJECTED:
                closing = f"Rejected by the NVD: {row.description or 'no reason was given'}"
            else:
                verdict = _verdict(row, checked, names, parts)
                if verdict.kind == NOT_AFFECTED:
                    closing = (
                        "The products of the component changed."
                        if is_new_choice
                        else "According to the current data, this version is not affected."
                    )
            if closing:
                if result:
                    result.closed_at, result.closing_reason = now, closing
                    changed.append(result)
                continue
            if result is None:
                created.append(
                    Result(
                        checked=checked,
                        cve=row.cve,
                        kind=verdict.kind,
                        reason=verdict.reason,
                        opened_at=now,
                    )
                )
            elif (result.kind, result.reason) != (verdict.kind, verdict.reason):
                result.kind, result.reason = verdict.kind, verdict.reason
                changed.append(result)
    fields = ["kind", "reason", "closed_at", "closing_reason"]
    Result.objects.bulk_update(changed, fields, batch_size=500)
    Result.objects.bulk_create(created, batch_size=1000)
