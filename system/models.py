from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models


class Backup(models.Model):
    """What is known of a backup. The file itself is only read by the worker, and never by `web`."""

    class Status(models.TextChoices):
        RUNNING = "running", "Running"
        GOOD = "good", "Succeeded"
        FAILED = "failed", "Failed"
        FOUND = "found", "Not checked"  # a file of the folder that nothing recorded

    class Origin(models.TextChoices):
        SCRIPT = "script", "deploy/backup.sh"
        JOB = "job", "Application"
        FOUND = "found", "Found in the folder"

    class Place(models.TextChoices):
        UNKNOWN = "", "Not known"
        DEFAULT = "default", "backups/"  # of deploy/backup.sh
        ROOT = "root", "Folder of the backups"

    made_at = models.DateTimeField()
    name = models.CharField(max_length=100)  # never its folder
    size = models.PositiveBigIntegerField(default=0)
    version = models.CharField(max_length=30, blank=True)  # of the application. "": not known
    status = models.CharField(max_length=10, choices=Status, default=Status.GOOD)
    origin = models.CharField(max_length=10, choices=Origin, default=Origin.SCRIPT)
    place = models.CharField(max_length=10, choices=Place, blank=True)
    folder = models.CharField(max_length=200, blank=True)  # inside the root
    is_present = models.BooleanField(null=True)  # None: nobody could look
    failure = models.CharField(max_length=300, blank=True)
    job = models.ForeignKey("jobs.Job", null=True, on_delete=models.SET_NULL, related_name="+")

    class Meta:
        ordering = ["-made_at", "-pk"]

    def __str__(self):
        return self.name


class BackupSettings(models.Model):
    """A single row: when the admins are warned, where the job writes, and what it found there."""

    days = models.PositiveSmallIntegerField(
        "Days without a backup before a warning",
        default=7,
        help_text="0: no warning, for example when another tool makes the backups.",
    )
    folder = models.CharField(
        "Folder",
        max_length=200,
        blank=True,
        help_text="Inside the folder chosen on the machine, such as daily. Empty: that folder "
        "itself. It is created if it does not exist.",
    )
    keep = models.PositiveSmallIntegerField(
        "Backups to keep",
        default=7,
        validators=[MinValueValidator(1), MaxValueValidator(365)],
        help_text="From 1 to 365. The older ones made by the application are deleted once a new "
        "one succeeded. Those of deploy/backup.sh are never deleted.",
    )
    checked_at = models.DateTimeField(editable=False, null=True)  # by the worker
    problem = models.CharField(editable=False, max_length=300, blank=True)

    class Meta:
        verbose_name = "backup settings"

    def __str__(self):
        return "settings"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def audit_fields(self):
        return {"days": self.days, "folder": self.folder, "keep": self.keep}


class Updates(models.Model):
    """A single row: the versions found by the last check. The address is in system.releases."""

    versions = models.JSONField(default=list)
    checked_at = models.DateTimeField(null=True)  # with success
    failed_at = models.DateTimeField(null=True)
    failure = models.CharField(max_length=300, blank=True)

    def __str__(self):
        return "last check"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)
