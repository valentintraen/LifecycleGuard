"""Sending of the messages. Only the worker runs it, one at a time."""

import logging
import time

from django.db import transaction
from django.utils import timezone

from config_store.internet import Busy, InternetError, Refused, Unclear, send
from config_store.services import outbound_proxy
from jobs.models import Job
from jobs.services import Interrupted

from . import rules, watch
from .models import Delivery
from .services import State, due, old_messages, read_secret, site_url

logger = logging.getLogger(__name__)

SECONDS = 15  # for one message
# The whole job must end before jobs.services.MAX_DURATION. What is left waits for the next one.
MAX_SECONDS = 120


def run(job):
    """Run by the worker: return the status of the job and a message."""
    problem = ""
    if watch.is_due(timezone.now()):
        try:
            watch.run(job)
        except Interrupted:
            raise
        except Exception:  # the messages that already wait are sent
            logger.exception("The events could not be read")
            problem = " The events could not be read: see the log of the worker."
    old_messages(timezone.now()).delete()
    # This job is alone: a message that is still being sent has lost its worker.
    lost = Delivery.objects.filter(state=State.SENDING).update(
        state=State.UNCLEAR,
        finished_at=timezone.now(),
        message="The worker stopped during the sending. The message was perhaps received.",
    )
    old = Delivery.objects.filter(
        state=State.WAITING, asked_at__lt=timezone.now() - rules.MAX_AGE
    ).update(
        state=State.FAILED,
        finished_at=timezone.now(),
        message="It waited for more than one day: it was not sent.",
    )
    end, counts = time.monotonic() + MAX_SECONDS, dict.fromkeys(State, 0)
    counts[State.UNCLEAR], counts[State.FAILED] = lost, old
    while time.monotonic() < end and (delivery := _claim()):
        counts[_deliver(delivery)] += 1
    text = ", ".join(f"{state.label.lower()}: {counts[state]}" for state in State if counts[state])
    has_failed = sum(counts.values()) > counts[State.SENT]
    status = Job.Status.FAILED if has_failed or problem else Job.Status.DONE
    return status, (f"Messages {text}." if text else "Nothing to send.") + problem


@transaction.atomic
def _claim():
    waiting = due(timezone.now()).select_for_update(of=["self"], skip_locked=True)
    delivery = waiting.select_related("contact").order_by("next_try_at", "pk").first()
    if delivery:
        delivery.state, delivery.tries = State.SENDING, delivery.tries + 1
        delivery.save(update_fields=["state", "tries"])
    return delivery


def _deliver(delivery):
    state, message, again = State.SENT, "", None
    try:
        _send(delivery)
    except Unclear as error:
        state, message = State.UNCLEAR, str(error)
    except InternetError as error:
        is_final = isinstance(error, Refused) and not isinstance(error, Busy)
        delay = None if is_final or delivery.is_test else rules.next_delay(delivery.tries)
        again = delay and timezone.now() + delay
        state, message = State.WAITING if again else State.FAILED, str(error)
    except ValueError as error:
        state, message = State.FAILED, str(error)
    # Not `save`: the contact point may have been deleted meanwhile, with its messages.
    Delivery.objects.filter(pk=delivery.pk).update(
        state=state,
        message=message[:300],
        next_try_at=again or delivery.next_try_at,
        finished_at=None if again else timezone.now(),
    )
    return state


def _send(delivery):
    contact = delivery.contact
    address = rules.parse_url(read_secret(contact.encrypted_url))
    headers = rules.parse_headers(read_secret(contact.encrypted_headers))
    values = {
        "title": delivery.title,
        "text": delivery.text,
        "event": delivery.event,
        "count": delivery.count,
        "url": site_url(delivery.path),
        "secret": read_secret(contact.encrypted_secret),
    }
    body = rules.render(contact.body, contact.format, values)
    send(
        address,
        contact.method,
        headers | {"Content-Type": rules.CONTENT_TYPES[contact.format]},
        body,
        outbound_proxy() if contact.uses_proxy else None,
        seconds=SECONDS,
        ca_certificate=contact.ca_certificate,
    )
