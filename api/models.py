import hashlib
import secrets

from django.db import models
from django.utils import timezone

from accounts.roles import Role
from inventory.models import Tag, unique_name
from inventory.rules import NAME_LENGTH

PREFIX = "lcg_"  # so that a tool that looks for published secrets can recognize it


def digest(token):
    """The token has 256 random bits: nobody can find it from its hash, even without a salt."""
    return hashlib.sha256(token.encode()).hexdigest()


class Token(models.Model):
    """Access of an application. The token itself is displayed once, and never stored."""

    # Not a role of a person: it allows nothing of what they allow. See access.supervision.
    SUPERVISION = "status"
    ROLES = [
        (Role.VIEWER, "Read"),
        (Role.MANAGER, "Read, and start collections"),
        (SUPERVISION, "Supervision only"),
    ]

    name = models.CharField(max_length=NAME_LENGTH, help_text="The application that uses it.")
    role = models.CharField("Rights", max_length=10, choices=ROLES, default=Role.VIEWER)
    expires_on = models.DateField("Last day", help_text="At most two years from now.")
    digest = models.CharField(max_length=64, unique=True, editable=False)
    start = models.CharField(max_length=12, editable=False)  # displayed, to recognize it
    # Servers that it can see: see accounts/scope.py.
    tags = models.ManyToManyField(
        Tag,
        verbose_name="tags of the visible servers",
        blank=True,
        related_name="+",
        help_text="It only sees the servers that have one of them. Without any, it sees none. "
        "Choose none for a supervision token: it never sees a server.",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    created_by = models.CharField(max_length=150, editable=False)
    last_used_at = models.DateTimeField(null=True, editable=False)
    revoked_at = models.DateTimeField(null=True, editable=False)

    class Meta:
        ordering = [models.functions.Lower("name")]
        constraints = [unique_name("token")]
        verbose_name = "API token"

    def __str__(self):
        return self.name

    def get_username(self):
        """In the audit log, in the place of a person."""
        return f"API: {self.name}"

    def audit_fields(self):
        return {
            "name": self.name,
            "rights": self.get_role_display(),
            "last day": f"{self.expires_on:%Y-%m-%d}",
            "tags": ", ".join(tag.name for tag in self.tags.all()),
        }

    def renew(self):
        """Return a new token. The former one no longer works."""
        token = PREFIX + secrets.token_urlsafe(32)
        self.digest, self.start = digest(token), token[: len(PREFIX) + 4]
        return token

    @property
    def is_supervision(self):
        return self.role == self.SUPERVISION

    @property
    def is_expired(self):
        return timezone.now().date() > self.expires_on

    @property
    def is_valid(self):
        return self.revoked_at is None and not self.is_expired
