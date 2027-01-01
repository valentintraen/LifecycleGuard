"""Import of the EPSS scores. Only the worker runs it, one at a time."""

from django.db import transaction
from django.utils import timezone

from config_store.internet import InternetError, Refused, fetch
from config_store.services import outbound_proxy
from jobs.models import Job
from jobs.services import ensure_running

from . import feed as epss
from .feed import FeedError
from .models import Epss, EpssFile
from .rules import WARNING_AGE

SECONDS = 60  # for each day tried. The whole job must end before jobs.services.MAX_DURATION
KEPT = "The former scores are kept."


def run(job):
    """Run by the worker: return the status of the job and a message."""
    try:
        now = timezone.now()
        body, refused = _download(now)
        found = epss.parse(epss.unpacked(body), now)
        size = _save(job, found)
        if now - found.published_at > WARNING_AGE:  # imported, but the site publishes nothing new
            text = f"The scores of the site are old: published on {found.published_at:%Y-%m-%d}."
            _note_failure(job, text)
            return Job.Status.FAILED, text
    except (InternetError, FeedError) as error:
        _note_failure(job, str(error))
        return Job.Status.FAILED, f"{error} {KEPT}"
    message = f"EPSS: {size} scores, published on {found.published_at:%Y-%m-%d}."
    return Job.Status.DONE, " ".join([message, *refused])


def _download(now):
    """The most recent file, and why those of the days after it were not used.

    Only an answer of the site makes another day tried: a failure of the network, or a password that
    the proxy refuses, would be the same.
    """
    limits = {"max_bytes": epss.MAX_BYTES, "max_unpacked": epss.MAX_UNPACKED, "seconds": SECONDS}
    proxy, refused, last = outbound_proxy(), [], ""
    for day in epss.days(now):
        try:
            return fetch(epss.HOST, epss.path(day), proxy, **limits).body, refused
        except Refused as error:
            refused.append(epss.why_not_used(day, error.status, error))
            last = f"{day}: {error}"
    raise InternetError(f"No file of the last days could be downloaded. {last}")


@transaction.atomic
def _save(job, feed):
    ensure_running(job)
    EpssFile.objects.get_or_create(pk=1)
    file = EpssFile.objects.select_for_update().get(pk=1)
    if file.published_at and feed.published_at < file.published_at:
        raise FeedError("The file is older than the one already imported.")
    if reason := epss.refusal(file.entries, len(feed.scores)):
        raise FeedError(reason)
    Epss.objects.all().delete()
    rows = (Epss(cve=cve, score=own[0], percentile=own[1]) for cve, own in feed.scores.items())
    Epss.objects.bulk_create(rows, batch_size=5000)
    file.model, file.published_at, file.entries = feed.model, feed.published_at, len(feed.scores)
    file.imported_at, file.failed_at, file.failure = timezone.now(), None, ""
    file.save()
    return file.entries


@transaction.atomic
def _note_failure(job, message):
    ensure_running(job)
    values = {"failure": message[:300], "failed_at": timezone.now()}
    EpssFile.objects.update_or_create(pk=1, defaults=values)
