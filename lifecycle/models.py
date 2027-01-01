from django.db import models

from catalog.models import Component

from .rules import address_of


class Import(models.Model):
    """A single row: the last successful import."""

    generated_at = models.DateTimeField()  # by endoflife.date
    succeeded_at = models.DateTimeField()

    def __str__(self):
        return f"{self.succeeded_at}"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)


class Product(models.Model):
    """A product of endoflife.date. It is never deleted: its dates can be in use."""

    class Problem(models.TextChoices):
        MISSING = "missing", "no longer published"
        INVALID = "invalid", "could not be read"

    name = models.CharField(max_length=100, unique=True)
    label = models.CharField(max_length=200)
    aliases = models.JSONField(default=list)
    identifiers = models.JSONField(default=list)
    # Last import that contained valid data for this product: the age of its dates.
    confirmed_at = models.DateTimeField()
    # Publication of these dates by endoflife.date. Empty until the next import.
    published_at = models.DateTimeField(null=True)
    labels = models.JSONField(default=dict)  # names of the supports
    problem = models.CharField(max_length=10, choices=Problem, blank=True)

    class Meta:
        ordering = ["label", "name"]

    def __str__(self):
        return self.label


class Cycle(models.Model):
    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name="cycles")
    name = models.CharField(max_length=100)
    release_date = models.DateField(null=True)
    # Without a date, what was true when the data was published. False never means "supported".
    is_eol = models.BooleanField()
    eol_date = models.DateField(null=True)
    # Standard or active support, then extended support. Empty: not published.
    is_eoas = models.BooleanField(null=True)
    eoas_date = models.DateField(null=True)
    is_eoes = models.BooleanField(null=True)
    eoes_date = models.DateField(null=True)
    # Last version published in the cycle. Empty: not known.
    latest = models.CharField(max_length=100, blank=True)
    latest_date = models.DateField(null=True)

    class Meta:
        ordering = ["pk"]
        constraints = [
            models.UniqueConstraint(fields=["product", "name"], name="cycle_unique_name")
        ]

    def __str__(self):
        return self.name


class ProductMatch(models.Model):
    """Product followed by a component. Without a match, a person has to decide."""

    class Basis(models.TextChoices):
        EOL = "eol", "Main end of life"
        EOAS = "eoas", "End of the standard or active support"
        EOES = "eoes", "End of the extended support"

    component = models.OneToOneField(
        Component, on_delete=models.CASCADE, related_name="product_match"
    )
    # Empty: no product applies to this component.
    product = models.ForeignKey(
        Product, null=True, on_delete=models.PROTECT, related_name="matches"
    )
    basis = models.CharField(max_length=4, choices=Basis, default=Basis.EOL)
    # Chosen by the worker. What a person chose is never changed by it.
    is_automatic = models.BooleanField(default=False)
    reason = models.CharField(max_length=100, blank=True)
    # What an automatic choice depends on: see automatic.key_of.
    key = models.TextField(blank=True)

    def __str__(self):
        return f"{self.component}: {self.product or 'no product'}"


class ManualDate(models.Model):
    """Version and dates entered by a person, used only when no product is confirmed."""

    component = models.ForeignKey(Component, on_delete=models.CASCADE, related_name="manual_dates")
    version = models.CharField(max_length=100)  # like the name of a cycle: 3.11
    release_date = models.DateField(null=True, blank=True)
    eol_date = models.DateField(null=True, blank=True)
    # Where they come from: an address, or a text such as "contract with the publisher".
    origin = models.CharField(max_length=300, blank=True)
    author = models.CharField(max_length=150)  # a copy: the date outlives the account
    entered_at = models.DateTimeField()

    class Meta:
        ordering = ["pk"]
        constraints = [
            models.UniqueConstraint(fields=["component", "version"], name="manual_date_unique")
        ]

    def __str__(self):
        return f"{self.component} {self.version}"

    @property
    def origin_url(self):
        return address_of(self.origin)
