from django.conf import settings
from django.contrib.postgres.fields import ArrayField
from django.db import models

from catalog.models import Component

from .rules import Target, source_label


class Exemption(models.Model):
    """Decision of a person: a CVE does not concern a version. It is never deleted, but closed."""

    class Closing(models.TextChoices):
        UNDONE = "undone", "Undone"
        ENDED = "ended", "Ended"
        QUESTIONED = "questioned", "Questioned"
        REPLACED = "replaced", "Replaced"

    component = models.ForeignKey(Component, on_delete=models.CASCADE, related_name="exemptions")
    # With the component: see rules.Target.
    source = models.CharField(max_length=61)
    package = models.CharField(max_length=255, blank=True)
    origin = models.CharField(max_length=10)
    version = models.CharField(max_length=255)
    cve = models.CharField("CVE", max_length=20)
    reason = models.CharField(max_length=500)
    # What was known at the decision: see rules.question.
    state = models.JSONField()
    was_exploited = models.BooleanField(null=True)
    was_urgent = models.BooleanField(default=False)  # P1 at that time
    # Keys of the tags that the author could see: the mark only concerns the servers with one of
    # them, whatever the author can see later. None: every server, by an admin.
    tags = ArrayField(models.BigIntegerField(), null=True)
    # Displayed to the author at the decision. Any other one is not verified.
    installations = models.ManyToManyField("collect.Installation", related_name="+")
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    author_name = models.CharField(max_length=150)  # readable once the account is deleted
    created_at = models.DateTimeField()
    closed_at = models.DateTimeField(null=True)
    closing = models.CharField(max_length=10, choices=Closing, blank=True)
    closing_reason = models.CharField(max_length=200, blank=True)

    class Meta:
        ordering = ["-pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["component", "source", "package", "origin", "version", "cve"],
                condition=models.Q(closed_at=None),
                name="exemption_unique_active",
            )
        ]

    def __str__(self):
        return f"{self.cve} for {self.version}"

    @property
    def target(self):
        return Target(self.component_id, self.source, self.package, self.origin, self.version)

    @property
    def source_label(self):
        return source_label(self.source)
