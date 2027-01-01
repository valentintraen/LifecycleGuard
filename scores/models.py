from django.db import models


class Epss(models.Model):
    """Probability that a CVE is exploited in the next 30 days. The daily file replaces them all."""

    cve = models.CharField("CVE", max_length=25, primary_key=True)
    score = models.FloatField()
    percentile = models.FloatField()

    def __str__(self):
        return self.cve


class EpssFile(models.Model):
    """A single row: the last import. A failure keeps what the former one saved."""

    model = models.CharField(max_length=40, blank=True)
    published_at = models.DateTimeField(null=True)
    imported_at = models.DateTimeField(null=True)
    entries = models.PositiveIntegerField(default=0)
    failed_at = models.DateTimeField(null=True)
    failure = models.CharField(max_length=300, blank=True)

    def __str__(self):
        return "EPSS"
