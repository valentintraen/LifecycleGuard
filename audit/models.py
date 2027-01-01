from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models

MINIMUM, MAXIMUM = 90, 36500  # days


def describe(details):
    """One line per field. A change is stored as [before, after]."""
    return [
        f"{name}: {value[0]} → {value[1]}" if isinstance(value, list) else f"{name}: {value}"
        for name, value in details.items()
    ]


class AuditEntry(models.Model):
    """Names are copied, so that an entry stays readable once the user or object is deleted."""

    created_at = models.DateTimeField(auto_now_add=True)
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    author_name = models.CharField(max_length=150, blank=True)
    action = models.CharField(max_length=100)
    object_type = models.CharField(max_length=50)
    object_name = models.CharField(max_length=200)
    details = models.JSONField(default=dict)

    class Meta:
        ordering = ["-pk"]
        verbose_name_plural = "audit entries"

    def __str__(self):
        return f"{self.action}: {self.object_name}"

    @property
    def detail_lines(self):
        return describe(self.details)


class Retention(models.Model):
    """A single row: how long the entries are kept. Without it, or without a number: for ever."""

    days = models.PositiveIntegerField(
        "Days",
        null=True,
        blank=True,
        validators=[MinValueValidator(MINIMUM), MaxValueValidator(MAXIMUM)],
        help_text="90 at least. Empty: the entries are never deleted.",
    )
    checked_at = models.DateTimeField(editable=False, null=True)  # by the worker

    class Meta:
        verbose_name = "retention of the audit log"
        constraints = [
            models.CheckConstraint(
                condition=models.Q(days=None) | models.Q(days__gte=MINIMUM),
                name="audit_retention_minimum",
            )
        ]

    def __str__(self):
        return "settings"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def audit_fields(self):
        return {"days": self.days or "no limit"}
