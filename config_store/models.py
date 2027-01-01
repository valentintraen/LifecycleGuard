from django.db import models


class OutboundProxy(models.Model):
    """A single row. Without an address, the worker contacts the Internet directly."""

    address = models.CharField(
        max_length=300, blank=True, help_text="Such as http://proxy.example.com:3128."
    )
    username = models.CharField(max_length=100, blank=True)
    # Encrypted, and excluded from every form: see OutboundProxyForm.
    encrypted_password = models.TextField(editable=False, blank=True)

    class Meta:
        verbose_name = "outbound proxy"

    def __str__(self):
        return "settings"

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    def audit_fields(self):
        return {"address": self.address, "username": self.username}
