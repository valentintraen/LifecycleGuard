from django.db import models

from .feeds import FIXED, OPEN, UNDETERMINED


class Source(models.Model):
    """Last import of a database. A failure keeps what the former one saved."""

    key = models.CharField(max_length=20, primary_key=True)
    imported_at = models.DateTimeField(null=True)
    published_at = models.DateTimeField(null=True)
    sizes = models.JSONField(default=dict)  # {release: number of entries}
    failed_at = models.DateTimeField(null=True)
    failure = models.CharField(max_length=300, blank=True)

    def __str__(self):
        return self.key

    @property
    def dated_at(self):
        """The oldest one counts: a site can publish old data every day."""
        return self.imported_at and min(self.imported_at, self.published_at)


class Advisories(models.Model):
    """What a database says about a package of a release."""

    release = models.CharField(max_length=61)
    package = models.CharField(max_length=200)
    # [[CVE, kind, fixed version, is minor]]. Null when it could not be read.
    entries = models.JSONField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["release", "package"], name="advisories_unique")
        ]

    def __str__(self):
        return f"{self.release} {self.package}"


class CheckedPackage(models.Model):
    """A version of a package seen on a server. Servers with the same one share its findings."""

    release = models.CharField(max_length=61)
    package = models.CharField(max_length=255)
    version = models.CharField(max_length=255)
    source = models.CharField(max_length=255, blank=True)  # RPM only
    seen_at = models.DateTimeField()  # on any server
    # Import it was compared with. Empty when it could not be compared.
    imported_at = models.DateTimeField(null=True)
    dated_at = models.DateTimeField(null=True)
    # Rules it was compared with. The default is in the database: see rules.RULES.
    rules = models.PositiveSmallIntegerField(db_default=1)
    reason = models.CharField(max_length=200, blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["release", "package", "version"], name="checked_package_unique"
            )
        ]

    def __str__(self):
        return f"{self.package} {self.version} ({self.release})"


class Finding(models.Model):
    """A CVE of a version. It is never deleted, but closed. A new row opens if it comes back."""

    class Kind(models.TextChoices):
        FIXED = FIXED, "Fixed by an update"
        OPEN = OPEN, "Without a fix"
        UNDETERMINED = UNDETERMINED, "Undetermined"

    package = models.ForeignKey(CheckedPackage, on_delete=models.CASCADE, related_name="findings")
    cve = models.CharField("CVE", max_length=20)
    kind = models.CharField(max_length=12, choices=Kind)
    fixed_version = models.CharField(max_length=255, blank=True)
    is_minor = models.BooleanField()  # "unimportant" for Debian
    opened_at = models.DateTimeField()
    closed_at = models.DateTimeField(null=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["package", "cve"],
                condition=models.Q(closed_at=None),
                name="finding_unique_open",
            )
        ]

    def __str__(self):
        return f"{self.cve} {self.package}"
