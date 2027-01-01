"""Contact points, notifications, and the messages that wait for the worker."""

from datetime import timedelta

from cryptography.fernet import InvalidToken
from django.conf import settings
from django.db import transaction
from django.db.models import Count, OuterRef, Q, Subquery
from django.utils import timezone

from audit.changes import save_form
from audit.log import record
from config.crypto import decrypt
from jobs.models import Job
from jobs.services import enqueue_alone

from . import watch
from .events import example
from .models import Contact, Delivery, LinkAddress, Notification
from .rules import plain

State = Delivery.State
KEPT = timedelta(days=90)
EXAMPLE = "Example, sent by a person: nothing below is real."


def save_contact(author, form):
    def save():
        return save_form(author, form, extra=form.secret_changes)

    contact = form.instance
    if contact.pk and contact.is_enabled and "is_enabled" in form.changed_data:
        return watch.change(contact.notifications.all(), save)  # what happened meanwhile is lost
    return save()


# What changes the things that are told. The rest only changes when and how. The contact point too:
# nothing was looked for while the former one was disabled.
RULES = {"is_enabled", "contact", "threshold", "days", "scope", "tags", "ignored"}


def save_notification(author, form):
    notification = form.instance
    if notification.pk is None:
        with transaction.atomic():
            save_form(author, form)
            watch.record_present([notification.pk])
        return notification
    if RULES & set(form.changed_data):
        return watch.change([notification], lambda: save_form(author, form))
    return save_form(author, form)


def limited_to(tag):
    """Names of the notifications that a tag limits: see inventory.services.TAG_USES."""
    found = Notification.objects.filter(is_limited=True, tags=tag)
    return [f"Notification {notification}" for notification in found]


def wrong_messages():
    """Those that a person has to look at."""
    recent = timezone.now() - timedelta(days=7)
    return Delivery.objects.filter(
        state__in=[State.FAILED, State.UNCLEAR], is_test=False, created_at__gt=recent
    )


def not_sent(user):
    """See dashboards.services.WAITING."""
    if not user.is_admin or not (number := wrong_messages().count()):
        return []
    return [
        ("Messages of the webhooks that were not sent", number, "webhook_messages", "?state=wrong")
    ]


@transaction.atomic
def send_again(author, pk):
    """Return the message, or None if it cannot be sent: see Delivery.can_be_sent_again."""
    found = Delivery.objects.select_for_update(of=["self"]).select_related("contact")
    delivery = found.filter(pk=pk, state__in=[State.FAILED, State.UNCLEAR]).first()
    if delivery is None or not delivery.can_be_sent_again:
        return None
    now = timezone.now()
    delivery.state, delivery.tries, delivery.message = State.WAITING, 0, ""
    delivery.next_try_at, delivery.asked_at, delivery.finished_at = now, now, None
    delivery.save()
    record(author, "message sent again", delivery.contact, {"message": delivery.title})
    request_due()
    return delivery


def stored_secrets():
    """See config.crypto.STORED."""
    return [
        (
            f"Contact point {contact.name}",
            [
                contact.encrypted_url,
                *filter(None, [contact.encrypted_headers, contact.encrypted_secret]),
            ],
        )
        for contact in Contact.objects.all()
    ]


def read_secret(token):
    """Raise ValueError when the key of the application is not the one that wrote it."""
    try:
        return decrypt(token) if token else ""
    except InvalidToken:
        raise ValueError(
            "The stored address or secrets cannot be read: enter them again."
        ) from None


def site_url(path):
    """Never from a request: whoever sends it could choose where the links of the messages lead."""
    stored = LinkAddress.objects.first()
    address = stored and stored.address
    return f"{address or f'https://{settings.SITE_HOST}'}{path}"


def contacts():
    """With their last message."""
    last = Delivery.objects.filter(contact=OuterRef("pk")).order_by("-pk").values("pk")[:1]
    found = list(Contact.objects.annotate(last_pk=Subquery(last), number=Count("notifications")))
    messages = Delivery.objects.in_bulk([contact.last_pk for contact in found if contact.last_pk])
    for contact in found:
        contact.last = messages.get(contact.last_pk)
    return found


def notifications():
    return Notification.objects.select_related("contact").prefetch_related("tags")


@transaction.atomic
def send_test(author, contact, notification=None):
    """Return False when one already waits."""
    Contact.objects.select_for_update().get(pk=contact.pk)
    active = [State.WAITING, State.SENDING]
    waiting = contact.deliveries.filter(is_test=True, state__in=active)
    if waiting.filter(notification=notification).exists():
        return False
    if notification:
        event = notification.template
        message = example(event, notification.grouping, notification.title, notification.text)
        text = f"{EXAMPLE}\n{message.text}"
        values = vars(message) | {"text": text, "event": event}
    else:
        values = {
            "event": "test",
            "title": "LifecycleGuard: test message",
            "text": f"The contact point {plain(contact.name)} works. Nothing has to be done.",
        }
    contact.deliveries.create(is_test=True, notification=notification, **values)
    record(author, "test message requested", notification or contact)
    request_due()
    return True


def old_messages(now):
    return Delivery.objects.filter(finished_at__lt=now - KEPT)


def due(now):
    """A disabled contact point only sends its test messages: the other ones wait."""
    ready = Q(state=State.WAITING, next_try_at__lte=now)
    return Delivery.objects.filter(ready & (Q(contact__is_enabled=True) | Q(is_test=True)))


def request_due():
    """Called often by the worker."""
    lost = Delivery.objects.filter(state=State.SENDING)
    now = timezone.now()
    waits = due(now).exists() or lost.exists() or old_messages(now).exists()
    if waits or watch.is_due(now):
        enqueue_alone(None, Job.Type.NOTIFY)
