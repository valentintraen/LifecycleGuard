from django.contrib.postgres.fields import ArrayField
from django.contrib.postgres.indexes import GinIndex
from django.db import models

from catalog.models import Component

from .verdict import AFFECTED, AUTHOR, REVIEW

# Index of the names used by the CVEs


class Name(models.Model):
    """A vendor and a product, as the NVD or an author writes them, in lower case."""

    vendor = models.CharField(max_length=200, blank=True)
    product = models.CharField(max_length=200)
    slug = models.CharField(max_length=200, db_index=True)  # see rules.slug
    created_at = models.DateTimeField()

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=["vendor", "product"], name="name_unique"),
        ]

    def __str__(self):
        return f"{self.vendor or 'unknown vendor'} / {self.product}"


class Listing(models.Model):
    """The names of a CVE. Without it, a search would read the content of every CVE."""

    cve = models.CharField(max_length=25, primary_key=True)
    names = ArrayField(models.IntegerField())  # keys of Name
    # See verdict.packages_of. They are not in Name: a package is never a product to choose.
    packages = ArrayField(models.CharField(max_length=200), default=list)
    # Not rejected, and no product is named: nobody can link it to a component.
    is_unlinked = models.BooleanField()
    # What was published could not be read: the names are the former ones, and can be incomplete.
    is_unreadable = models.BooleanField(default=False)
    serial = models.PositiveIntegerField()  # value of Index.serial when it was written

    class Meta:
        indexes = [
            GinIndex(fields=["names"], name="listing_names"),
            GinIndex(fields=["packages"], name="listing_packages"),
            models.Index(fields=["serial"], name="listing_serial"),
            models.Index(
                fields=["cve"], condition=models.Q(is_unlinked=True), name="listing_unlinked"
            ),
            models.Index(
                fields=["cve"], condition=models.Q(is_unreadable=True), name="listing_unreadable"
            ),
        ]

    def __str__(self):
        return self.cve


class Index(models.Model):
    """A single row."""

    # It grows with each group of changes. They are saved one transaction at a time: when a value
    # is visible, every change with a lower one is visible too.
    serial = models.PositiveIntegerField(default=1)
    # False until the CVEs imported by a former version are all listed.
    is_complete = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.serial}"


# Decisions


class Decision(models.Model):
    """The products of a component.

    Automatic: the worker adds the products without doubt, and a person can add or refuse some.
    Without any choice, a person has to decide. Not automatic: the list of a person, that the worker
    never changes. Without any choice, no product applies.
    """

    component = models.OneToOneField(
        Component, on_delete=models.CASCADE, related_name="nvd_decision"
    )
    decided_at = models.DateTimeField()
    # Last key of Name when a person saw the products: the later ones are new, whatever their date.
    # None: decided before this field, or by the worker, which reads the new names itself.
    known = models.PositiveIntegerField(null=True)
    # Detectors of the component at that time. After a change, it can be about something else.
    detectors = models.TextField()
    is_automatic = models.BooleanField(default=False)
    # Written by automatic.run: what the choice depends on, and what it was evaluated with.
    key = models.TextField(blank=True)
    evaluated = models.TextField(blank=True)
    serial = models.PositiveIntegerField(default=0)
    note = models.TextField(blank=True)  # why nothing was chosen, or what was ignored
    # [[vendor, product, why]] that can concern an installed version, and that nobody chose.
    to_check = models.JSONField(default=list, blank=True)
    # [[vendor, product, why]]: perhaps other names of the chosen products.
    doubts = models.JSONField(default=list, blank=True)
    # Code of other products, written by included.update, for the lists of a person too:
    # [{"of", "about": [words], "names": [[vendor, product]], "has_same_versions"}]
    included = models.JSONField(default=list, blank=True)
    included_state = models.TextField(blank=True)

    def __str__(self):
        return f"{self.component}"

    def is_new(self, name):
        """Was this row of Name added after what the person saw?"""
        if self.known is None:
            return name.created_at > self.decided_at
        return name.pk > self.known

    @property
    def is_pending(self):
        return self.is_automatic and not self.evaluated


class Refusal(models.Model):
    """A product that a person left out: it never comes back alone."""

    decision = models.ForeignKey(Decision, on_delete=models.CASCADE, related_name="refusals")
    vendor = models.CharField(max_length=200, blank=True)
    product = models.CharField(max_length=200)
    versions = models.JSONField(default=list)  # [[version, is partial]] installed at that time

    class Meta:
        ordering = ["vendor", "product"]
        constraints = [
            models.UniqueConstraint(fields=["decision", "vendor", "product"], name="refusal_unique")
        ]

    def __str__(self):
        return f"{self.vendor or 'unknown vendor'} / {self.product}"


class Choice(models.Model):
    decision = models.ForeignKey(Decision, on_delete=models.CASCADE, related_name="choices")
    vendor = models.CharField(max_length=200, blank=True)
    product = models.CharField(max_length=200, blank=True)  # empty: every product of the vendor
    is_automatic = models.BooleanField(default=False)
    reason = models.CharField(max_length=300, blank=True)

    class Meta:
        ordering = ["vendor", "product"]
        constraints = [
            models.UniqueConstraint(fields=["decision", "vendor", "product"], name="choice_unique")
        ]

    def __str__(self):
        return f"{self.vendor or 'unknown vendor'} / {self.product or 'all products'}"


# Comparison


class Failure(models.Model):
    """The last comparison of this component failed. Deleted after one that succeeds."""

    component = models.OneToOneField(Component, on_delete=models.CASCADE, related_name="+")
    state = models.TextField()  # what was read: see failures
    tries = models.PositiveSmallIntegerField()
    next_try_at = models.DateTimeField()

    def __str__(self):
        return f"{self.component}"


class CheckedVersion(models.Model):
    """A version of a component seen on a server. Servers with the same one share its results."""

    component = models.ForeignKey(Component, on_delete=models.CASCADE, related_name="nvd_versions")
    version = models.CharField(max_length=255)
    is_partial = models.BooleanField()  # the tag 8.4 of an image: any 8.4.x
    compared_at = models.DateTimeField()
    # What it was compared with. All must be up to date to say that nothing was found.
    serial = models.PositiveIntegerField()
    rules = models.PositiveSmallIntegerField()
    decided_at = models.DateTimeField()
    includes = models.JSONField(default=list)  # Decision.included
    packages = ArrayField(models.CharField(max_length=500), default=list)  # see choices.packages_of

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["component", "version", "is_partial"], name="checked_version_unique"
            )
        ]

    def __str__(self):
        return f"{self.component} {self.version}"


class Result(models.Model):
    """A CVE of a version. It is never deleted, but closed. A new row opens if it comes back."""

    class Kind(models.TextChoices):
        AFFECTED = AFFECTED, "Affected"
        AUTHOR = AUTHOR, "Affected, according to the author of the CVE"
        REVIEW = REVIEW, "To review"

    checked = models.ForeignKey(CheckedVersion, on_delete=models.CASCADE, related_name="results")
    cve = models.CharField("CVE", max_length=25)
    kind = models.CharField(max_length=10, choices=Kind)
    reason = models.CharField(max_length=300, blank=True)  # why it is to review
    opened_at = models.DateTimeField()
    closed_at = models.DateTimeField(null=True)
    closing_reason = models.TextField(blank=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["checked", "cve"],
                condition=models.Q(closed_at=None),
                name="result_unique_open",
            )
        ]

    def __str__(self):
        return f"{self.cve} {self.checked}"
