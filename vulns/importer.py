"""Import of the vulnerability databases. Only the worker runs it, one at a time."""

import ctypes
import gc
import logging
from datetime import UTC, timedelta
from email.utils import parsedate_to_datetime

from django.db import transaction
from django.utils import timezone

from config_store.internet import InternetError, fetch
from config_store.services import outbound_proxy
from jobs.models import Job
from jobs.services import ensure_running

from .feeds import FeedError
from .models import Advisories, Source
from .rules import refusal
from .services import compare_all
from .sources import DATABASES

logger = logging.getLogger(__name__)

# For each database. The whole job must end before jobs.services.MAX_DURATION.
SECONDS = 45
MIN_ENTRIES = 1000
KEPT = "Its former data is kept, and no CVE was closed."


def run(job):
    """Run by the worker: return the status of the job and a message."""
    proxy = None
    try:
        proxy = outbound_proxy()
    except InternetError as error:
        for database in DATABASES:
            _note_failure(job, database.key, str(error))
        return Job.Status.FAILED, f"{error} The former data is kept, and no CVE was closed."
    messages, has_failed = [], False
    for database in DATABASES:
        try:
            size = _import(job, database, proxy)
            messages.append(f"{database.label}: {size} entries.")
        except (InternetError, FeedError) as error:
            _note_failure(job, database.key, str(error))
            messages.append(f"{database.label}: {error} {KEPT}")
            has_failed = True
        _give_memory_back()
    return (Job.Status.FAILED if has_failed else Job.Status.DONE), " ".join(messages)


def _import(job, database, proxy):
    response = fetch(
        database.host,
        database.path,
        proxy,
        max_bytes=database.max_bytes,
        seconds=SECONDS,
        max_unpacked=database.max_unpacked,
    )
    published_at = _date(response.modified)
    parsed = database.parse(response.body)
    del response  # not needed while saving
    return _save(job, database.key, parsed, published_at)


def _give_memory_back():
    """The worker runs for months: without this, it keeps the hundreds of megabytes of an import."""
    gc.collect()
    trim = getattr(ctypes.CDLL(None), "malloc_trim", None)  # only in the C library of Linux
    if trim:
        trim(0)


def _date(text):
    try:
        moment = parsedate_to_datetime(text)
    except ValueError:
        moment = None
    if moment is None or moment.tzinfo is None or moment > timezone.now() + timedelta(days=1):
        raise FeedError("The publication date is not valid.")
    return moment.astimezone(UTC)


@transaction.atomic
def _save(job, key, parsed, published_at):
    ensure_running(job)
    Source.objects.get_or_create(key=key)
    source = Source.objects.select_for_update().get(key=key)
    sizes = parsed.counts()
    if source.published_at and published_at < source.published_at:
        raise FeedError("The answer is older than the data already imported.")
    if reason := refusal(source.sizes, sizes, MIN_ENTRIES):
        raise FeedError(reason)
    Advisories.objects.filter(release__in={*source.sizes, *sizes}).delete()
    Advisories.objects.bulk_create(
        (
            Advisories(release=release, package=package, entries=entries)
            for release, packages in parsed.releases.items()
            for package, entries in packages.items()
        ),
        batch_size=1000,
    )
    source.sizes, source.published_at, source.imported_at = sizes, published_at, timezone.now()
    source.failure, source.failed_at = "", None
    source.save()
    compare_all(source)
    return sum(sizes.values())


@transaction.atomic
def _note_failure(job, key, message):
    ensure_running(job)
    values = {"failure": message[:300], "failed_at": timezone.now()}
    Source.objects.update_or_create(key=key, defaults=values)
