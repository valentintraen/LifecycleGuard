from django.db import models

from accounts.scope import scoped
from catalog.models import Component, Detector
from inventory.models import Server

PROVIDERS = [("distribution", "Distribution"), ("other", "Other repository")]


class Installation(models.Model):
    """A version seen on a server. It is never deleted when it disappears, but ended."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="installations")
    component = models.ForeignKey(Component, on_delete=models.CASCADE, related_name="installations")
    origin = models.CharField(max_length=10, choices=Detector.Type)
    name = models.CharField(max_length=500)  # package, command, image or address
    version = models.CharField(max_length=255)
    full_version = models.CharField(max_length=255)
    source_package = models.CharField(max_length=255, blank=True)
    source_version = models.CharField(max_length=255, blank=True)
    # Who provides a package: see catalog/origins.py. Empty when it is not certain.
    provider = models.CharField(max_length=12, choices=PROVIDERS, blank=True)
    repository = models.CharField(max_length=100, blank=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    ended_at = models.DateTimeField(null=True)
    # Found, or no longer found, just after a change of the detectors: perhaps not a change of the
    # server. Nobody is told.
    start_is_unsure = models.BooleanField(default=False)
    end_is_unsure = models.BooleanField(default=False)
    # Written by the admin who closed it: see collect/closing.py. Their name is in the audit log.
    closing_reason = models.CharField(max_length=500, blank=True)

    objects = scoped("server")

    class Meta:
        ordering = ["pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["server", "component", "origin", "full_version"],
                condition=models.Q(ended_at=None),
                name="installation_unique_open",
            )
        ]

    def __str__(self):
        return f"{self.component} {self.version}"


class PinReading(models.Model):
    """What the last collection knows about the APT pins of a server. Without it: never read."""

    class State(models.TextChoices):
        READ = "read", "Read"
        ABSENT = "absent", "No APT"
        FAILED = "failed", "Unknown"

    server = models.OneToOneField(Server, on_delete=models.CASCADE, related_name="pin_reading")
    state = models.CharField(max_length=6, choices=State)
    reason = models.CharField(max_length=200, blank=True)
    checked_at = models.DateTimeField()
    # The last success: the pins stored are those of this date.
    read_at = models.DateTimeField(null=True)

    objects = scoped("server")

    def __str__(self):
        return f"{self.server}: {self.get_state_display()}"


class Pin(models.Model):
    """See catalog/pins.py. Replaced by each reading."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="pins")
    package = models.CharField(max_length=500)
    pin = models.CharField(max_length=500)
    priority = models.IntegerField(null=True)
    file = models.CharField(max_length=255)

    objects = scoped("server")

    class Meta:
        ordering = ["package", "pk"]

    def __str__(self):
        return f"{self.package}: {self.pin}"
