from django.db import models


class DeletedAccount(models.Model):
    """A deleted account that was made anonymous. Its key is its number: nothing else is kept."""

    made_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = "deleted account"

    def __str__(self):
        """Never a username: they have no space."""
        return f"Deleted account no. {self.pk}"
