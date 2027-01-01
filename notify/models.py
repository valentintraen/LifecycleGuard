from datetime import time

from django.contrib.postgres.fields import ArrayField
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from catalog.models import Component
from inventory.models import Tag, unique_name
from inventory.rules import NAME_LENGTH

from . import rules
from .events import ALL, CVE, EOL, GROUPINGS, TEMPLATES, THRESHOLDS
from .rules import JSON, TEXT

DEFAULT_BODY = '{"text": "{{ title }}\\n{{ text }}\\n{{ url }}"}'


class Contact(models.Model):
    """A site that receives messages. Several notifications can use it."""

    class Method(models.TextChoices):
        POST = "POST", "POST"
        PUT = "PUT", "PUT"

    class Format(models.TextChoices):
        JSON = JSON, "JSON"
        TEXT = TEXT, "Text"

    name = models.CharField(max_length=NAME_LENGTH)
    is_enabled = models.BooleanField("Enabled", default=True)
    method = models.CharField(max_length=4, choices=Method, default=Method.POST)
    format = models.CharField(max_length=4, choices=Format, default=Format.JSON)
    body = models.TextField("Message", default=DEFAULT_BODY, max_length=20_000)
    uses_proxy = models.BooleanField(
        "Use the outbound proxy",
        default=True,
        help_text="The one of the page Internet access, if there is one. Clear it for a site of "
        "your own network.",
    )
    ca_certificate = models.TextField(
        "Certificate authority",
        blank=True,
        max_length=50_000,
        help_text="Only for a site whose certificate is signed by your own authority: its "
        "certificate, in PEM. It is not a secret.",
    )
    # Host and port. The rest of the address often contains a token.
    place = models.CharField(max_length=300, editable=False)
    # Encrypted, and excluded from every form: see ContactForm.
    encrypted_url = models.TextField(editable=False)
    encrypted_headers = models.TextField(editable=False, blank=True)
    encrypted_secret = models.TextField(editable=False, blank=True)

    class Meta:
        ordering = [models.functions.Lower("name")]
        constraints = [unique_name("contact")]
        verbose_name = "contact point"

    def __str__(self):
        return self.name

    def audit_fields(self):
        return {
            "name": self.name,
            "enabled": self.is_enabled,
            "site": self.place,
            "method": self.method,
            "format": self.format,
            "outbound proxy": self.uses_proxy,
            "certificate authority": bool(self.ca_certificate),
        }


class Notification(models.Model):
    """What a contact point is told, and when. The same template can be used several times."""

    class Frequency(models.TextChoices):
        NOW = rules.NOW, rules.FREQUENCIES[rules.NOW]
        HOUR = rules.HOUR, rules.FREQUENCIES[rules.HOUR]
        DAY = rules.DAY, rules.FREQUENCIES[rules.DAY]
        WEEK = rules.WEEK, rules.FREQUENCIES[rules.WEEK]

    name = models.CharField(max_length=NAME_LENGTH)
    is_enabled = models.BooleanField("Enabled", default=True)
    contact = models.ForeignKey(
        Contact,
        on_delete=models.CASCADE,
        related_name="notifications",
        verbose_name="contact point",
    )
    template = models.CharField(
        max_length=10, choices=[(key, item.label) for key, item in TEMPLATES.items()]
    )
    threshold = models.PositiveSmallIntegerField(
        "CVEs", choices=THRESHOLDS, default=1, help_text="A CVE whose score arrives later is told."
    )
    days = models.PositiveSmallIntegerField(
        "Days before the end of life",
        default=180,
        validators=[MinValueValidator(1), MaxValueValidator(1000)],
        help_text="It is told once when this time is reached, then once at the end of life.",
    )
    # A limited notification whose tags were all deleted tells nothing about a server.
    is_limited = models.BooleanField(default=False)
    tags = models.ManyToManyField(Tag, blank=True, related_name="+")
    ignored = models.ManyToManyField(Component, blank=True, related_name="+")
    grouping = models.CharField("Messages", max_length=10, choices=GROUPINGS, default=ALL)
    frequency = models.CharField(max_length=10, choices=Frequency, default=Frequency.NOW)
    # Only for every day and every week.
    at = models.TimeField("Time", default=time(8))
    weekday = models.PositiveSmallIntegerField(
        "Day", choices=list(enumerate(rules.WEEKDAYS)), default=0
    )
    time_zone = models.CharField(max_length=50, default="UTC")
    # Empty: the ready one of the template.
    title = models.CharField(max_length=200, blank=True)
    text = models.TextField(blank=True, max_length=5000)
    # Not before: None for the next look of the worker.
    next_at = models.DateTimeField(null=True, editable=False)
    # When everything new was told, or recorded. Older changes are not read any more.
    looked_at = models.DateTimeField(null=True, editable=False)

    class Meta:
        ordering = [models.functions.Lower("name")]
        constraints = [unique_name("notification")]

    def __str__(self):
        return self.name

    def audit_fields(self):
        return {
            "name": self.name,
            "enabled": self.is_enabled,
            "contact point": str(self.contact),
            "template": self.get_template_display(),
            "CVEs": self.get_threshold_display() if self.template == CVE else "",
            "days before the end": self.days if self.template == EOL else "",
            "tags": self.tags_text,
            "ignored software": ", ".join(item.name for item in self.ignored.all()),
            "messages": self.get_grouping_display(),
            "frequency": self.when,
            "title": self.title,
            "text": self.text,
        }

    @property
    def tags_text(self):
        if not self.is_limited:
            return ""
        return ", ".join(tag.name for tag in self.tags.all()) or "none left"

    @property
    def when(self):
        time_ = f"{self.at:%H:%M} {self.time_zone}"
        if self.frequency == self.Frequency.WEEK:
            return f"Every week, {self.get_weekday_display()}, {time_}"
        if self.frequency == self.Frequency.DAY:
            return f"Every day, {time_}"
        return self.get_frequency_display()


class Known(models.Model):
    """Something that a notification already told, or that existed before it."""

    notification = models.ForeignKey(Notification, on_delete=models.CASCADE, related_name="known")
    key = models.CharField(max_length=200)
    servers = ArrayField(models.BigIntegerField(), default=list)
    level = models.PositiveSmallIntegerField(default=0)
    told_at = models.DateTimeField()

    class Meta:
        constraints = [models.UniqueConstraint(fields=["notification", "key"], name="known_unique")]

    def __str__(self):
        return self.key


class LinkAddress(models.Model):
    """A single row: the address of the application in the links of the messages."""

    address = models.CharField(
        "Address of the application",
        max_length=300,
        blank=True,
        help_text="Such as https://guard.example.com. Empty: the one of the installation.",
    )

    class Meta:
        verbose_name = "address of the links"

    def __str__(self):
        return "settings"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def audit_fields(self):
        return {"address": self.address}


class Watch(models.Model):
    """A single row: the last time when the worker looked for something new."""

    started_at = models.DateTimeField(null=True)

    def __str__(self):
        return f"{self.started_at}"


class Delivery(models.Model):
    """A message for a contact point."""

    class State(models.TextChoices):
        WAITING = "waiting", "Waiting"
        SENDING = "sending", "Being sent"
        SENT = "sent", "Sent"
        FAILED = "failed", "Not sent"
        # Never tried again alone: the message would perhaps arrive twice.
        UNCLEAR = "unclear", "Perhaps received"

    contact = models.ForeignKey(Contact, on_delete=models.CASCADE, related_name="deliveries")
    # None: a test of the contact point, or a notification that was deleted since.
    notification = models.ForeignKey(
        Notification, null=True, on_delete=models.SET_NULL, related_name="deliveries"
    )
    is_test = models.BooleanField(default=False)
    event = models.CharField(max_length=50)
    title = models.CharField(max_length=200)
    text = models.TextField()
    count = models.PositiveIntegerField(default=1)
    path = models.CharField(max_length=300, default="/")  # page of the application
    state = models.CharField(max_length=10, choices=State, default=State.WAITING)
    tries = models.PositiveSmallIntegerField(default=0)
    created_at = models.DateTimeField(default=timezone.now)
    asked_at = models.DateTimeField(default=timezone.now)  # by a person, when it is sent again
    next_try_at = models.DateTimeField(default=timezone.now)
    finished_at = models.DateTimeField(null=True)
    message = models.CharField(max_length=300, blank=True)  # why it was not sent

    class Meta:
        ordering = ["-pk"]
        verbose_name_plural = "deliveries"
        indexes = [
            models.Index(
                fields=["next_try_at"],
                condition=models.Q(state__in=["waiting", "sending"]),
                name="delivery_queue",
            )
        ]

    def __str__(self):
        return self.title

    @property
    def can_be_sent_again(self):
        """The messages of a disabled contact point would wait, then be too old."""
        is_wrong = self.state in (self.State.FAILED, self.State.UNCLEAR)
        return is_wrong and (self.is_test or self.contact.is_enabled)
