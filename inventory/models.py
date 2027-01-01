from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models.functions import Lower

from accounts.scope import scoped
from config.language import tr

from .rules import DEFAULT_PORT, NAME_LENGTH, fingerprint, host_key_file, is_valid_address


def unique_name(model):
    return models.UniqueConstraint(
        Lower("name"),
        name=f"{model}_unique_name",
        violation_error_message=f"A {model.replace('_', ' ')} with that name already exists.",
    )


def validate_address(value):
    if not is_valid_address(value):
        raise ValidationError("Enter an IP address or a host name.")


class Tag(models.Model):
    """Label of some servers, given by a person or by the name of the server."""

    class Color(models.TextChoices):
        # None of them is the red, amber or green that tells a state on every page.
        BLUE = "blue", "Blue"
        COPPER = "copper", "Copper"
        TEAL = "teal", "Teal"
        VIOLET = "violet", "Violet"
        OLIVE = "olive", "Olive"
        ROSE = "rose", "Rose"
        CYAN = "cyan", "Cyan"
        OCHRE = "ochre", "Ochre"
        PLUM = "plum", "Plum"
        SLATE = "slate", "Slate"

    name = models.CharField(max_length=NAME_LENGTH)
    color = models.CharField(max_length=10, choices=Color, default=Color.BLUE)
    # Evaluated by PostgreSQL only, which can stop it: see services.named.
    expression = models.CharField(
        "expression on the name",
        max_length=100,
        blank=True,
        help_text="Every server whose name matches gets this tag, the new ones too, and loses it "
        "when its name no longer matches. Upper and lower case are the same. Examples: ^web- for "
        "the names that start with web-, or -(test|dev)$ for those that end with -test or -dev. "
        "Leave it empty to choose the servers one by one.",
    )

    objects = scoped(is_tag=True)

    class Meta:
        ordering = [Lower("name")]
        constraints = [unique_name("tag")]

    def __str__(self):
        return self.name

    def audit_fields(self):
        return {"name": self.name, "color": self.color, "expression": self.expression}


class SSHProfile(models.Model):
    class Auth(models.TextChoices):
        KEY = "key", "Private key"
        PASSWORD = "password", "Password"

    name = models.CharField(max_length=NAME_LENGTH)
    username = models.CharField(max_length=100, help_text="Account used on the servers.")
    auth_type = models.CharField("authentication", max_length=10, choices=Auth, default=Auth.KEY)
    docker_uses_sudo = models.BooleanField(
        "use sudo for Docker",
        default=False,
        help_text="If the account cannot run docker by itself. "
        "Needs a script on each server: see the guide of the SSH account.",
    )
    # Encrypted, and excluded from every form: see SSHProfileForm.
    encrypted_secret = models.TextField(editable=False)
    encrypted_passphrase = models.TextField(editable=False, blank=True)

    class Meta:
        ordering = [Lower("name")]
        constraints = [unique_name("ssh_profile")]
        verbose_name = "SSH profile"

    def __str__(self):
        return self.name

    @property
    def trusts_first_contact(self):
        """A private key is never sent to the server, unlike a password."""
        return self.auth_type == self.Auth.KEY

    def audit_fields(self):
        return {
            "name": self.name,
            "username": self.username,
            "authentication": self.auth_type,
            "sudo for Docker": self.docker_uses_sudo,
        }


class ConnectionStatus(models.TextChoices):
    """Result of a connection. Anything other than OK means that nothing is known."""

    OK = "ok", "Connected"
    HOST_KEY_NEW = "host_key_new", "Host key to approve"
    HOST_KEY_CHANGED = "host_key_changed", "Host key changed"
    NO_PROFILE = "no_profile", "No SSH profile"
    UNKNOWN_NAME = "unknown_name", "Unknown host name"
    UNREACHABLE = "unreachable", "Unreachable"
    TIMEOUT = "timeout", "Timed out"
    NOT_SSH = "not_ssh", "SSH negotiation failed"
    BAD_SECRET = "bad_secret", "Unreadable SSH secret"
    AUTH_FAILED = "auth_failed", "Login refused"
    COMMAND_FAILED = "command_failed", "Commands refused"


CONNECTION_HELP = {
    ConnectionStatus.OK: "The SSH profile can log in and run commands.",
    ConnectionStatus.HOST_KEY_NEW: "No credentials were sent. An admin must approve the host key "
    "before a password is used.",
    ConnectionStatus.HOST_KEY_CHANGED: "The server presented a different host key than the "
    "approved one. No credentials were sent. The server may have been reinstalled, or another "
    "machine may be answering in its place.",
    ConnectionStatus.NO_PROFILE: "This server was not contacted: choose an SSH profile first.",
    ConnectionStatus.UNKNOWN_NAME: "The application cannot find the IP address of this host name. "
    "Use the full name, with its domain, or the IP address. To use short names, set DNS_SEARCH.",
    ConnectionStatus.UNREACHABLE: "Check the address, the port, and the firewall.",
    ConnectionStatus.TIMEOUT: "The server did not answer in time. Check the address, the port, "
    "and the firewall.",
    ConnectionStatus.NOT_SSH: "Something answered, but no SSH session could be negotiated. Check "
    "the port; the server may also be too old.",
    ConnectionStatus.BAD_SECRET: "The secret of the SSH profile cannot be used. Check the private "
    "key and its passphrase. No credentials were sent.",
    ConnectionStatus.AUTH_FAILED: "The server refused the username, or the key or password.",
    ConnectionStatus.COMMAND_FAILED: "The login worked, but the account cannot run commands.",
}


def in_service(rows, path=""):
    """Without the decommissioned servers (INV-10).

    `path`: from a row to its server, such as "server__". Every number, list and message about all
    the servers goes through it: tests/test_decommissioned.py lists the queries that do not.
    """
    return rows.filter(**{f"{path}decommissioned_at": None})


class Server(models.Model):
    name = models.CharField(max_length=NAME_LENGTH)
    address = models.CharField(
        max_length=253, validators=[validate_address], help_text="IP address or host name."
    )
    port = models.PositiveIntegerField(
        "SSH port",
        default=DEFAULT_PORT,
        validators=[MinValueValidator(1), MaxValueValidator(65535)],
    )
    profile = models.ForeignKey(
        SSHProfile,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="servers",
        verbose_name="SSH profile",
        help_text="Can be chosen later, but the server cannot be contacted without one.",
    )
    tags = models.ManyToManyField(Tag, through="ServerTag", blank=True, related_name="servers")
    notes = models.TextField(blank=True, help_text="Visible to every user: no secret here.")
    is_suspended = models.BooleanField(
        "suspended", default=False, help_text="A suspended server is kept but no longer contacted."
    )
    # It no longer runs: never contacted, and counted nowhere. Only changed by services.py.
    decommissioned_at = models.DateTimeField(editable=False, null=True)
    decommissioned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        editable=False,
        on_delete=models.SET_NULL,
        related_name="+",
    )
    # Readable once the account is deleted.
    decommissioned_by_name = models.CharField(max_length=150, editable=False, blank=True)
    os = models.CharField("system", max_length=200, editable=False, blank=True)
    # As in the vulnerability databases: "debian:trixie". See catalog/packages.py.
    release = models.CharField(max_length=61, editable=False, blank=True)
    # Host keys are stored as "type base64". Only services.py changes the fields below.
    host_key = models.TextField(editable=False, blank=True)
    # Accepted at first contact, without an admin: enough for a private key, not for a password.
    host_key_is_automatic = models.BooleanField(editable=False, default=False)
    pending_host_key = models.TextField(editable=False, blank=True)
    connection_status = models.CharField(
        max_length=20, choices=ConnectionStatus, editable=False, blank=True
    )
    tested_at = models.DateTimeField(editable=False, null=True)
    last_contact = models.DateTimeField(editable=False, null=True)

    objects = scoped()

    class Meta:
        ordering = [Lower("name")]
        constraints = [unique_name("server")]

    def __str__(self):
        return self.name

    def audit_fields(self):
        return {
            "name": self.name,
            "address": self.address,
            "port": self.port,
            "profile": str(self.profile or ""),
            "tags": self._tags(by_person=True),
            "tags given by the name": self._tags(by_name=True),
            "notes": self.notes,
            "suspended": self.is_suspended,
            "host key": self.fingerprint,
        }

    @property
    def why_not_contacted(self):
        """ "decommissioned", "suspended", or "" when it can be contacted."""
        if self.decommissioned_at:
            return "decommissioned"
        return "suspended" if self.is_suspended else ""

    @property
    def label(self):
        """Its name in a list of choices or of names."""
        if not self.decommissioned_at:
            return self.name
        return f"{self.name} ({tr(self.decommissioned_text)})"

    @property
    def decommissioned_text(self):
        """Beside its name, wherever a file or a list of choices has it."""
        day, name = f"{self.decommissioned_at:%Y-%m-%d}", self.decommissioned_by_name
        return f"decommissioned on {day} by {name}"

    def _tags(self, **reason):
        links = ServerTag.objects.filter(server=self, **reason).order_by(Lower("tag__name"))
        return ", ".join(links.values_list("tag__name", flat=True))

    @property
    def fingerprint(self):
        return fingerprint(self.host_key)

    @property
    def pending_fingerprint(self):
        return fingerprint(self.pending_host_key)

    @property
    def has_changed_key(self):
        return bool(self.host_key and self.pending_host_key not in ("", self.host_key))

    @property
    def pending_host_key_file(self):
        return host_key_file(self.pending_host_key)

    @property
    def connection_help(self):
        return CONNECTION_HELP.get(self.connection_status, "")

    def forget_connection(self):
        """The address or port changed: it may be another machine. Return the changed fields."""
        self.host_key = self.pending_host_key = self.connection_status = ""
        self.tested_at, self.host_key_is_automatic = None, False
        return [
            "host_key",
            "host_key_is_automatic",
            "pending_host_key",
            "connection_status",
            "tested_at",
        ]


class ServerTag(models.Model):
    """A server has a tag for one of these reasons, or for both. Without any, there is no row."""

    server = models.ForeignKey(Server, on_delete=models.CASCADE, related_name="+")
    tag = models.ForeignKey(Tag, on_delete=models.CASCADE, related_name="+")
    by_person = models.BooleanField(default=True)
    by_name = models.BooleanField(default=False)

    class Meta:
        db_table = "inventory_server_tags"
        unique_together = [("server", "tag")]

    def __str__(self):
        return f"{self.server}: {self.tag}"
