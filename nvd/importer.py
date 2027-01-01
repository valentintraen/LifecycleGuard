"""Import of the files of the NVD. Only the worker runs it, one file for each job."""

import shutil
import tempfile

from django.db import OperationalError, transaction
from django.utils import timezone

from config_store.internet import InternetError, NotFound, download, save
from config_store.services import outbound_proxy
from jobs.models import Job
from jobs.services import ensure_running

from . import feed as nvd
from . import services
from .feed import FeedError, Mismatch
from .models import File, State, Vulnerability
from .rules import FULL_SPACE, MAX_GAP, UPDATE_SPACE, UPDATES, belongs_to, has_gap, is_optional

META_SECONDS = 20
FILE_SECONDS = 120  # the whole job must end before jobs.services.MAX_DURATION
BATCH = 1000
KEPT = "The former data is kept."
ERRORS = (InternetError, FeedError)


def run_full(job):
    """The next yearly file of the complete import."""
    state = State.objects.first()
    if state is None:
        return Job.Status.FAILED, "The complete import was not confirmed: see the page NVD data."
    name = state.is_active and services.next_file(state)
    if not name:
        return Job.Status.FAILED, "No complete import is in progress: see the page NVD data."
    try:
        return Job.Status.DONE, _import_year(job, name)
    except ERRORS as error:
        return Job.Status.FAILED, f"{name}: {error} {KEPT}"


def run_update(job):
    """The last changes, then the file of a new year if there is one."""
    if services.blocked():
        return Job.Status.FAILED, services.blocked()
    try:
        meta = _meta(UPDATES)
        if has_gap(State.objects.get().covered_until, meta.published_at):
            reason = f"More than {MAX_GAP.days} days passed without an update."
            return Job.Status.FAILED, _catch_up(job, reason)
        if services.must_read_again():
            return Job.Status.FAILED, _catch_up(job, "This version reads more in the files.")
        message = _import(job, UPDATES, meta, UPDATE_SPACE)
    except ERRORS as error:
        _note_failure(job, UPDATES, str(error))
        return Job.Status.FAILED, f"{error} {KEPT}"
    now = timezone.now()
    name = str(now.year)
    if name not in services.imported_years():
        try:
            message += " " + _import_year(job, name)
        except ERRORS as error:
            message += f" {name}: {error}"
    return Job.Status.DONE, message


def _catch_up(job, reason):
    with transaction.atomic():
        ensure_running(job)
        services.request_catch_up(reason)
    return f"{reason} The complete files are checked again first."


def _import_year(job, name):
    services.start_try(name)
    now = timezone.now()
    try:
        return _import(job, name, _meta(name), FULL_SPACE)
    except NotFound:
        if not is_optional(name, now):
            _note_failure(job, name, "The site does not publish this file.")
            raise
        with transaction.atomic():
            ensure_running(job)
            File.objects.filter(name=name).update(
                is_absent=True, checked_at=now, failed_at=None, failure=""
            )
        return f"{name}: not published yet. The other years are used."
    except ERRORS as error:
        _note_failure(job, name, str(error))
        raise


def _meta(name):
    body = download(
        nvd.HOST,
        nvd.path(name, "meta"),
        outbound_proxy(),
        max_bytes=nvd.MAX_META,
        seconds=META_SECONDS,
    )
    return nvd.parse_meta(body, timezone.now())


def _import(job, name, meta, space, is_retry=False):
    known = File.objects.filter(name=name).first() or File(name=name)
    if known.published_at and meta.published_at < known.published_at:
        raise FeedError("The file is older than the one already imported.")
    is_read = known.imported_at and known.content_version == nvd.CONTENT
    if is_read and meta.sha256 == known.sha256:
        with transaction.atomic():
            _save_file(name, meta)
            ensure_running(job)
        return f"{name}: no change since the last import."
    _need(space)
    with tempfile.TemporaryFile() as file:  # without a name: it never outlives the worker
        save(
            nvd.HOST,
            nvd.path(name, "json.gz"),
            outbound_proxy(),
            file,
            max_bytes=nvd.MAX_BYTES,
            seconds=FILE_SECONDS,
        )
        try:
            nvd.check(file, meta)
        except Mismatch:
            latest = _meta(name)
            if is_retry or latest == meta:
                raise
            # Replaced between the two downloads.
            return _import(job, name, latest, space, is_retry=True)
        try:
            return _save(job, name, meta, file, known.entries)
        except OperationalError as error:
            if getattr(error.__cause__, "sqlstate", "") != "53100":  # disk_full
                raise
            raise FeedError("The disk of the database is full.") from None


def _need(space):
    free = shutil.disk_usage(tempfile.gettempdir()).free
    if free < space:
        raise FeedError(
            f"The disk of the worker has {free / 1e9:.1f} GB free, and {space / 1e9:.1f} GB "
            "are needed."
        )


@transaction.atomic
def _save(job, name, meta, file, former):
    """The whole file is saved, or nothing."""
    services.lock()
    read = saved = unreadable = 0
    batch = {}
    for item in nvd.read(file):
        entry = nvd.parse(item)
        if not belongs_to(entry.cve, name):
            raise FeedError("The file contains the CVEs of another year.")
        read += 1
        unreadable += entry.content is None
        batch[entry.cve] = entry
        if len(batch) == BATCH:
            saved += _save_batch(batch)
            batch = {}
    saved += _save_batch(batch)
    if not read or unreadable > nvd.MAX_UNREADABLE * read:
        raise FeedError("Too many CVEs of the file could not be read.")
    if name != UPDATES and 2 * read < former:
        raise FeedError("The file is much smaller than the previous one.")
    _save_file(
        name,
        meta,
        entries=read,
        unreadable=unreadable,
        imported_at=timezone.now(),
        content_version=nvd.CONTENT,
    )
    ensure_running(job)  # at the end: it locks the row of the job
    message = f"{name}: {read} CVEs read, {saved} new or changed."
    return message + (f" Content not readable: {unreadable}." if unreadable else "")


def _save_file(name, meta, **values):
    values |= {"sha256": meta.sha256, "published_at": meta.published_at}
    values |= {"checked_at": timezone.now(), "is_absent": False, "failed_at": None, "failure": ""}
    File.objects.update_or_create(name=name, defaults=values)
    if name == UPDATES:
        State.objects.filter(covered_until__lt=meta.published_at).update(
            covered_until=meta.published_at
        )


def _save_batch(batch):
    """A CVE is only replaced by a more recent description, or by the same one read better."""
    known = {
        row.cve: row for row in Vulnerability.objects.filter(cve__in=batch).defer("description")
    }
    rows = [
        Vulnerability(**vars(entry))
        for cve, entry in batch.items()
        if cve not in known or _is_better(entry, known[cve])
    ]
    for row in rows:
        # What was known stays known: a CVE does not leave the list because it cannot be read.
        if row.content is None and row.cve in known:
            row.is_exploited_apart |= known[row.cve].is_exploited
    fields = ["status", "modified_at", "published_at", "description", "content"]
    fields.append("is_exploited_apart")
    Vulnerability.objects.bulk_create(
        rows, update_conflicts=True, unique_fields=["cve"], update_fields=fields
    )
    for action in services.SAVED:
        action(rows)
    return len(rows)


def _is_better(entry, known):
    if entry.modified_at != known.modified_at:
        return entry.modified_at > known.modified_at
    if entry.content is None:  # the attack is read apart, even from the same description
        is_new = entry.is_exploited_apart and not known.is_exploited
        return known.content is None and is_new
    return entry.content != known.content


def _note_failure(job, name, message):
    with transaction.atomic():
        values = {"failed_at": timezone.now(), "failure": message[:300]}
        File.objects.update_or_create(name=name, defaults=values)
        ensure_running(job)
