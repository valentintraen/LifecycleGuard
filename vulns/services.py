from collections import Counter
from dataclasses import replace
from datetime import timedelta

from django.db import transaction
from django.db.models import Count
from django.utils import timezone

from jobs.models import Job

from .models import Advisories, CheckedPackage, Finding, Source
from .rules import (
    MAX_AGE,
    RULES,
    SOURCES,
    WARNING_AGE,
    Key,
    Summary,
    findings,
    key_of,
    merged,
    summary,
    system_of,
)
from .sources import DATABASES

# Packages that were not seen for longer are compared again when they come back.
KEPT = timedelta(days=30)


# Comparison


def check(release, installations):
    """Compare the packages of a server. Called at the end of a collection."""
    keys = {key for row in installations if (key := key_of(release, row)[0])}
    if not keys:
        return
    now = timezone.now()
    with transaction.atomic():
        # The same lock as an import: a package is never compared with a database being replaced.
        source = _locked_source(release)
        rows = [CheckedPackage(**vars(key), seen_at=now) for key in sorted(keys, key=str)]
        CheckedPackage.objects.bulk_create(
            rows,
            update_conflicts=True,
            unique_fields=["release", "package", "version"],
            update_fields=["seen_at", "source"],
        )
        names = {key.package for key in keys}
        for package in CheckedPackage.objects.filter(release=release, package__in=names):
            if _key(package) in keys and (
                package.imported_at is None
                or package.imported_at != source.imported_at
                or package.rules != RULES
            ):
                compare(source, package, now)


def _key(package):
    return Key(package.release, package.package, package.version, package.source)


def _locked_source(release):
    key = SOURCES[system_of(release)]
    Source.objects.get_or_create(key=key)
    return Source.objects.select_for_update().get(key=key)


def compare_all(source):
    """After an import, in the same transaction."""
    now = timezone.now()
    systems = [system for system, key in SOURCES.items() if key == source.key]
    for system in systems:
        recent = CheckedPackage.objects.filter(
            release__startswith=f"{system}:", seen_at__gt=now - KEPT
        )
        for package in recent.order_by("pk").iterator():
            compare(source, package, now)


def compare_outdated():
    """After an update that changes the rules: compare again with the data already imported."""
    outdated = CheckedPackage.objects.filter(imported_at__isnull=False).exclude(rules=RULES)
    # One transaction for each, so that the collections do not wait.
    for pk, release in list(outdated.order_by("-seen_at").values_list("pk", "release")):
        with transaction.atomic():
            source = _locked_source(release)
            compare(source, CheckedPackage.objects.get(pk=pk), timezone.now())


def compare(source, package, now):
    """Open and close the findings of a package. Without data about it, nothing is closed."""
    reason = _why_not(source, package)
    if reason is None:
        entries = _entries(package)
        if entries is None:
            reason = "What the database says about this package could not be read."
    if reason:
        # The former findings are kept, with the date of what they were compared with.
        package.reason = reason
        package.save(update_fields=["reason"])
        return
    key = _key(package)
    new = findings(key, entries)
    known = {finding.cve: finding for finding in package.findings.filter(closed_at=None)}
    closed = [finding.pk for cve, finding in known.items() if cve not in new]
    Finding.objects.filter(pk__in=closed).update(closed_at=now)
    changed, created = [], []
    for cve, (kind, fixed, is_minor) in new.items():
        values = {"kind": kind, "fixed_version": fixed, "is_minor": is_minor}
        finding = known.get(cve)
        if finding is None:
            created.append(Finding(package=package, cve=cve, opened_at=now, **values))
        elif any(getattr(finding, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(finding, name, value)
            changed.append(finding)
    Finding.objects.bulk_update(changed, ["kind", "fixed_version", "is_minor"], batch_size=1000)
    Finding.objects.bulk_create(created, batch_size=2000)
    package.reason, package.imported_at = "", source.imported_at
    package.dated_at, package.rules = source.dated_at, RULES
    package.save(update_fields=["reason", "imported_at", "dated_at", "rules"])


def _why_not(source, package):
    if source.imported_at is None:
        return "The database of this system was never imported."
    if package.release not in source.sizes:
        return "This release is not in the database."
    return None


def _entries(package):
    """A package that is not in the database never had any vulnerability."""
    names = {package.package, package.source} - {""}
    rows = Advisories.objects.filter(release=package.release, package__in=names)
    found = dict(rows.values_list("package", "entries"))
    entries = found.get(package.package, [])
    if package.source and package.source != package.package:
        return merged(entries, found.get(package.source, []))
    return entries


# Display


def packages_of(release, installations):
    """[(CheckedPackage or None, reason)] in the order of the installations."""
    keys = [key_of(release, row) for row in installations]
    names = {key.package for key, _ in keys if key}
    known = {
        _key(package): package
        for package in CheckedPackage.objects.filter(release=release, package__in=names)
    }
    return [
        (known.get(key), reason or ("" if key in known else "Not compared yet: collect again."))
        for key, reason in keys
    ]


def summaries(release, installations):
    """[Summary] of the installations of a server, in the same order."""
    now = timezone.now()
    packages = packages_of(release, installations)
    counts = {}
    pks = {package.pk for package, _ in packages if package}
    rows = Finding.objects.filter(package__in=pks, closed_at=None)
    for pk, kind, is_minor, number in rows.values_list("package", "kind", "is_minor").annotate(
        Count("pk")
    ):
        counts.setdefault(pk, Counter())[kind, is_minor] = number
    return [
        _summary(package, reason, counts.get(package.pk, {}) if package else {}, release, now)
        for package, reason in packages
    ]


def _summary(package, reason, counts, release, now):
    if package is None:
        return Summary(False, reason)
    if package.dated_at is None:
        return Summary(False, package.reason or "Not compared yet: collect again.")
    outdated = "" if package.rules == RULES else "The rules changed: it will be compared again."
    reason = package.reason or outdated
    if reason and not counts:
        return Summary(False, reason)
    found = summary(counts, system=system_of(release), dated_at=package.dated_at, now=now)
    return replace(found, reason=reason or found.reason)


def findings_of(release, installation):
    """(Summary, {section: findings}) of one installation."""
    [found] = summaries(release, [installation])
    [(package, _)] = packages_of(release, [installation])
    rows = package.findings.filter(closed_at=None) if package else []
    sections = {"fixed": [], "open": [], "undetermined": [], "minor": []}
    # The most recent first: CVE-2026-10000 comes before CVE-2026-9999.
    for row in sorted(rows, key=lambda row: [int(n) for n in row.cve[4:].split("-")], reverse=True):
        sections["minor" if row.is_minor else row.kind].append(row)
    return found, sections


def open_findings(installations, cves=None):
    """[open findings] of each (release, installation), limited to these CVEs.

    There can be 100,000 of them: they are tuples with the fields that are used, not models.
    """
    keys = [key_of(release, row)[0] for release, row in installations]
    known = [key for key in keys if key]
    packages = CheckedPackage.objects.filter(
        release__in={key.release for key in known},
        package__in={key.package for key in known},
        version__in={key.version for key in known},
    )
    asked = set(known)
    names = {package.pk: key for package in packages if (key := _key(package)) in asked}
    findings = Finding.objects.filter(closed_at=None, package__in=names)
    if cves is not None:
        findings = findings.filter(cve__in=cves)
    fields = ["package_id", "cve", "kind", "fixed_version", "is_minor", "opened_at"]
    found = {}
    for finding in findings.values_list(*fields, named=True):
        found.setdefault(names[finding.package_id], []).append(finding)
    return [found.get(key, []) for key in keys]


def data_status():
    """Age of each database, displayed wherever it is used."""
    known, now = Source.objects.in_bulk(), timezone.now()
    rows = []
    for database in DATABASES:
        source = known.get(database.key) or Source(key=database.key)
        dated_at = source.dated_at
        rows.append(
            {
                "database": database,
                "source": source,
                "size": sum(source.sizes.values()),
                "releases": ", ".join(sorted(name.partition(":")[2] for name in source.sizes)),
                "is_old": dated_at is None or now - dated_at > WARNING_AGE,
                "is_expired": dated_at is not None and now - dated_at > MAX_AGE,
            }
        )
    return rows


def import_is_active():
    return Job.objects.filter(type=Job.Type.CVE_IMPORT, status__in=Job.ACTIVE).exists()
