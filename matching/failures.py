"""Components whose comparison failed: the others are compared, and these ones are tried later.

Nothing is "none found" for them meanwhile: see services.
"""

import json
import logging

from django.db import InterfaceError, OperationalError, transaction
from django.utils import timezone

from catalog.models import Component
from jobs.services import Interrupted
from jobs.times import retry_delay

from .choices import detectors_of
from .installed import versions_by_component
from .models import Failure

logger = logging.getLogger(__name__)

REASON = "The comparison was stopped by an error: it will be tried again."


def attempt(failed, component, action, *args):
    """Run what concerns one component. None after an error, whose component is added to `failed`.

    `action` must save everything, or nothing.
    """
    try:
        return action(*args)
    except (Interrupted, OperationalError, InterfaceError):
        raise  # the job or the database, not this component
    except Exception:
        # The details may contain text from a server: they stay out of the interface.
        logger.exception("The comparison of the component %s failed", component)
    if component not in failed and _record(component):
        failed.add(component)
    return None


@transaction.atomic
def _record(component):
    """False when the component was deleted meanwhile: nothing is left to try again."""
    if not Component.objects.select_for_update(no_key=True).filter(pk=component).exists():
        return False
    now, former = timezone.now(), Failure.objects.filter(component=component).first()
    state = _states([component]).get(component, "")
    # Something else was read: the former attempts say nothing about it.
    tries = former.tries + 1 if former and former.state == state else 1
    values = {"tries": tries, "state": state, "next_try_at": now + retry_delay(tries)}
    Failure.objects.update_or_create(component_id=component, defaults=values)
    return True


def _states(components):
    """{component key: text}: when it changes, there is no reason to wait any more."""
    versions, rows = versions_by_component(components), Component.objects.filter(pk__in=components)
    found = {}
    rows = rows.select_related("product_match", "nvd_decision").prefetch_related("detectors")
    for row in rows:
        match, decision = getattr(row, "product_match", None), getattr(row, "nvd_decision", None)
        product, decided_at = match and match.product_id, decision and f"{decision.decided_at}"
        state = [detectors_of(row), row.name, row.cve_names, row.includes, product, decided_at]
        found[row.pk] = json.dumps([*state, sorted(versions.get(row.pk, ()))])
    return found


def waiting():
    """Keys of the components that must not be tried now."""
    rows = Failure.objects.filter(next_try_at__gt=timezone.now())
    rows = dict(rows.values_list("component", "state"))
    states = _states(rows) if rows else {}
    return {key for key, state in rows.items() if states.get(key) == state}


def are_due():
    return Failure.objects.exclude(component__in=waiting()).exists()


def clear(failed, skipped):
    """After a complete comparison: the other ones that were tried have no error any more.

    `skipped`: those that were waiting when it started. Their time can have come since.
    """
    Failure.objects.exclude(component__in=failed | skipped | waiting()).delete()


def try_again():
    """The worker starts: it can be a version of the application that corrects the error."""
    Failure.objects.update(next_try_at=timezone.now())


def as_unknown(failed):
    """What a job keeps: see Job.unknown."""
    names = Component.objects.filter(pk__in=failed).values_list("name", flat=True)
    reason = "Internal error: see the log of the worker."
    return [{"component": name, "reason": reason} for name in names]
