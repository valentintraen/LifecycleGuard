"""Reads the published versions on GitHub. Only the worker runs it, one at a time."""

from django.db import transaction
from django.utils import timezone

from config_store.internet import InternetError, NotFound, fetch
from config_store.services import outbound_proxy
from jobs.models import Job
from jobs.services import ensure_running

from . import releases
from .models import Updates
from .releases import ReleaseError

SECONDS = 60


def run(job):
    """Run by the worker: return the status of the job and a message.

    The address is the same for everybody. Nothing about this installation is sent.
    """
    try:
        versions = releases.parse(_download())
    except (InternetError, ReleaseError) as error:
        _save(job, failure=str(error)[:300], failed_at=timezone.now())
        return Job.Status.FAILED, str(error)
    now = timezone.now()
    _save(job, versions=versions, checked_at=now, failure="", failed_at=None)
    return Job.Status.DONE, f"Last published version: {versions[0]}."


def _download():
    limits = {"max_bytes": releases.MAX_BYTES, "seconds": SECONDS}
    try:
        return fetch(
            releases.HOST, releases.PATH, outbound_proxy(), headers=releases.HEADERS, **limits
        ).body
    except NotFound:
        raise InternetError("GitHub does not show the repository of LifecycleGuard.") from None


@transaction.atomic
def _save(job, **values):
    ensure_running(job)
    Updates.objects.update_or_create(pk=1, defaults=values)
