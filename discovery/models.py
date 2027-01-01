from django.db import models

from accounts.scope import scoped
from inventory.models import Server


class Suggestion(models.Model):
    """Software seen on a server by a discovery. Its page only displays what nothing watches."""

    class Kind(models.TextChoices):
        PACKAGE = "package", "Package with a service"
        SERVICE = "service", "Service without a package"
        IMAGE = "image", "Docker image"

    kind = models.CharField(max_length=10, choices=Kind)
    name = models.CharField(max_length=200)
    # Who ignored it is in the audit log, which names 50 of them at most.
    ignored_at = models.DateTimeField(null=True)
    # Declared from its page: what this component finds on a server is no longer suggested there.
    component = models.ForeignKey(
        "catalog.Component", on_delete=models.SET_NULL, null=True, related_name="+"
    )

    class Meta:
        ordering = ["name", "kind"]
        constraints = [
            models.UniqueConstraint(fields=["kind", "name"], name="suggestion_unique_name")
        ]

    def __str__(self):
        return self.name


class Sighting(models.Model):
    """Where it was seen, by the last discovery that could tell."""

    suggestion = models.ForeignKey(Suggestion, on_delete=models.CASCADE, related_name="sightings")
    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="sightings")
    version = models.CharField(max_length=100, blank=True)  # empty: not known
    source = models.CharField(max_length=100, blank=True)  # source package
    services = models.JSONField(default=list)
    ports = models.JSONField(null=True)  # such as "tcp/443". None: not known
    seen_at = models.DateTimeField()

    objects = scoped("server")

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["suggestion", "server"], name="sighting_unique")
        ]

    def __str__(self):
        return f"{self.suggestion}: {self.server}"


class Source(models.TextChoices):
    SERVICES = "services", "Services and their packages"
    PORTS = "ports", "Ports"
    CONTAINERS = "containers", "Docker images"


class SourceReading(models.Model):
    """What the last discovery knows about one source of a server."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="source_readings")
    source = models.CharField(max_length=10, choices=Source)
    # Why it is not known, or not completely. Empty: everything was read.
    reason = models.CharField(max_length=300, blank=True)
    checked_at = models.DateTimeField()
    read_at = models.DateTimeField(null=True)  # last time that something was read
    # Ports only: those whose program is not a service.
    others = models.JSONField(default=list)

    objects = scoped("server")

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["server", "source"], name="source_reading_unique")
        ]

    def __str__(self):
        return f"{self.server}: {self.source}"
