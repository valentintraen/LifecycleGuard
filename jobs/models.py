from dataclasses import dataclass

from django.conf import settings
from django.db import models

from accounts.scope import scoped
from inventory.models import Server, Tag


@dataclass(frozen=True)
class Application:
    name: str

    def get_username(self):
        return self.name


class Job(models.Model):
    class Type(models.TextChoices):
        COLLECT = "collect", "Collection"
        EOL_IMPORT = "eol_import", "EOL import"
        CVE_IMPORT = "cve_import", "CVE import"
        NVD_FULL = "nvd_full", "NVD complete file"
        NVD_UPDATE = "nvd_update", "NVD update"
        NVD_COMPARE = "nvd_compare", "NVD comparison"
        EPSS_IMPORT = "epss_import", "EPSS import"
        NOTIFY = "notify", "Notifications"
        VERSIONS = "versions", "Version check"
        DISCOVER = "discover", "Discovery"
        BACKUP = "backup", "Backup"

    class Status(models.TextChoices):
        QUEUED = "queued", "Queued"
        RUNNING = "running", "Running"
        DONE = "done", "Done"
        FAILED = "failed", "Failed"
        INTERRUPTED = "interrupted", "Interrupted"

    ACTIVE = (Status.QUEUED, Status.RUNNING)
    # Neither displayed to the other roles, nor started by them.
    ADMIN_ONLY = (Type.DISCOVER, Type.BACKUP)
    # By hundreds: see services.run_next.
    BY_SERVER = (Type.COLLECT, Type.DISCOVER)

    type = models.CharField(max_length=20, choices=Type)
    server = models.ForeignKey(Server, null=True, on_delete=models.CASCADE, related_name="jobs")
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+"
    )
    # Name of the application that requested it with the API, instead of a person.
    requested_with = models.CharField(max_length=150, blank=True)
    status = models.CharField(max_length=20, choices=Status, default=Status.QUEUED)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    message = models.TextField(blank=True)
    # What could not be determined: [{"component": name, "reason": text}]
    # Collections add "key", "causes", and "aside" for what nothing suggests, see collect.rules.
    unknown = models.JSONField(default=list)
    # Collections only: why the server itself seemed to have a problem, or "". None: not known.
    problem = models.CharField(max_length=200, null=True)  # noqa: DJ001
    # Collections only: {"mute": keys, "masked": keys, "clues": {key: detectors}}: see
    # collect.services.
    memory = models.JSONField(default=dict)

    # The imports concern no server, and every page can tell that one is running.
    objects = scoped("server", keeps_null=True)

    class Meta:
        ordering = ["-pk"]
        indexes = [
            models.Index(fields=["id"], condition=models.Q(status="queued"), name="job_queue")
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["type", "server"],
                condition=models.Q(status__in=["queued", "running"]),
                nulls_distinct=False,
                name="job_unique_active",
            )
        ]

    def __str__(self):
        label = self.get_type_display()
        return f"{label} of {self.server}" if self.server else label

    @property
    def author(self):
        """For the audit log: a user, an application, or None for the worker."""
        return self.requested_by or (
            Application(self.requested_with) if self.requested_with else None
        )

    @property
    def undetermined(self):
        return [item for item in self.unknown if not item.get("aside")]

    @property
    def aside(self):
        """Not determined either, and never "absent": nothing suggests that they are there."""
        return [item for item in self.unknown if item.get("aside")]

    @property
    def is_normal(self):
        return None if self.problem is None else not self.problem

    @property
    def lacks_curl(self):
        return any("curl" in item.get("causes", ()) for item in self.unknown)

    @property
    def is_active(self):
        return self.status in self.ACTIVE

    @property
    def can_restart(self):
        return self.status in (self.Status.FAILED, self.Status.INTERRUPTED)

    @property
    def seconds(self):
        if self.started_at and self.finished_at:
            return round((self.finished_at - self.started_at).total_seconds())
        return None


class Schedule(models.Model):
    """When a job of schedules.TASKS is requested by the worker."""

    type = models.CharField(max_length=20, choices=Job.Type, primary_key=True)
    is_enabled = models.BooleanField("Enabled", default=False)
    hours = models.PositiveSmallIntegerField("Frequency")
    # Only for whole days. Empty: counted from the last run.
    at = models.TimeField("Time", null=True, blank=True)
    time_zone = models.CharField(max_length=50, default="UTC")
    # Collections only. Without `is_limited`, every server. A limited schedule whose tags were all
    # deleted collects nothing: it never extends to servers that nobody chose.
    is_limited = models.BooleanField(default=False)
    tags = models.ManyToManyField(Tag, blank=True, related_name="+")
    next_run_at = models.DateTimeField(null=True)

    def __str__(self):
        return self.get_type_display()

    def audit_fields(self):
        tags = ", ".join(tag.name for tag in self.tags.all())
        return {
            "enabled": self.is_enabled,
            "hours": self.hours,
            "time": f"{self.at:%H:%M} {self.time_zone}" if self.at else "",
            "tags": tags or ("none left" if self.is_limited else ""),
        }


class Heartbeat(models.Model):
    """A single row: the last time a worker was alive."""

    seen_at = models.DateTimeField()

    def __str__(self):
        return f"{self.seen_at}"
