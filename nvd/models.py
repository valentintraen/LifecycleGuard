from django.db import models
from django.db.models.fields.json import KeyTextTransform, KeyTransform

from .feed import REJECTED


class State(models.Model):
    """A single row, created when a person confirms the first complete import."""

    requested_at = models.DateTimeField()  # start of the last complete import
    is_active = models.BooleanField(default=True)
    reason = models.CharField(max_length=200, blank=True)  # when the worker requested it
    # Every change published before is known. Empty until the first complete import is over.
    covered_until = models.DateTimeField(null=True)

    def __str__(self):
        return "NVD complete import"


class File(models.Model):
    """A file of the NVD: a year, or the last changes."""

    name = models.CharField(max_length=8, primary_key=True)
    sha256 = models.CharField(max_length=64, blank=True)
    published_at = models.DateTimeField(null=True)
    imported_at = models.DateTimeField(null=True)
    content_version = models.PositiveSmallIntegerField(default=1)  # see feed.CONTENT
    entries = models.PositiveIntegerField(default=0)
    unreadable = models.PositiveIntegerField(default=0)
    # Last time the site was asked, whatever changed since, with success.
    checked_at = models.DateTimeField(null=True)
    is_absent = models.BooleanField(default=False)  # at that time: a new year
    tries = models.PositiveSmallIntegerField(default=0)  # during this complete import
    failed_at = models.DateTimeField(null=True)
    failure = models.CharField(max_length=300, blank=True)

    def __str__(self):
        return self.name


class Vulnerability(models.Model):
    """A CVE as the NVD describes it. It is never deleted: a rejected one keeps its reason."""

    cve = models.CharField("CVE", max_length=25, primary_key=True)
    status = models.CharField(max_length=40)
    modified_at = models.DateTimeField()
    published_at = models.DateTimeField()
    description = models.TextField(blank=True)
    # See feed.parse. Null when it could not be read: such a CVE is never ignored.
    content = models.JSONField(null=True)
    # Read apart when the content could not be: an unreadable score must not hide an attack.
    is_exploited_apart = models.BooleanField(default=False)
    # Copies of two parts of `content`, written by PostgreSQL itself: they cannot be different. The
    # home page reads them for 20,000 CVEs, where opening each `content` takes most of the time.
    scores = models.GeneratedField(
        expression=KeyTransform("scores", "content"),
        output_field=models.JSONField(null=True),
        db_persist=True,
    )
    exploited_since = models.GeneratedField(
        expression=KeyTextTransform("exploited", "content"),
        output_field=models.TextField(null=True),
        db_persist=True,
    )

    def __str__(self):
        return self.cve

    @property
    def is_exploited(self):
        return self.is_exploited_apart or bool((self.content or {}).get("exploited"))

    @property
    def rejection_reason(self):
        return self.description if self.status == REJECTED else ""
