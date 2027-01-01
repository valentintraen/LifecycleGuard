from django.core.exceptions import ValidationError
from django.db import models
from django.db.models.functions import Lower
from django.utils import timezone

from inventory.models import unique_name

from .commands import is_valid_container_command, is_valid_pattern, target_error
from .inclusions import inclusion_text


class Component(models.Model):
    name = models.CharField(max_length=100)
    is_active = models.BooleanField(
        "active", default=True, help_text="An inactive component is no longer searched for."
    )

    ignored_if_present = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="hides",
        help_text="Not reported on the servers where this other component is found. For example, "
        "MySQL when MariaDB is installed.",
    )

    # Named by the catalog file. The product of endoflife.date gives dates only: XtraBackup has
    # those of MySQL, not its CVEs.
    eol_hint = models.CharField(max_length=100, editable=False, blank=True)
    # [[vendor, product]] that describe the component in the CVEs, in lower case.
    cve_names = models.JSONField(default=list, editable=False, blank=True)
    # Code of other components or products, see inclusions.py.
    includes = models.JSONField(default=list, editable=False, blank=True)
    # Changed in the interface: the catalog file does not replace it any more.
    includes_by_hand = models.BooleanField(default=False, editable=False)

    # Its detectors, or what hides it, were changed: see catalog/signals.py. What a collection then
    # finds or no longer finds is not a change of the server. None: before this was recorded.
    detection_changed_at = models.DateTimeField(null=True, default=timezone.now, editable=False)

    class Meta:
        ordering = [Lower("name")]
        constraints = [unique_name("component")]

    def __str__(self):
        return self.name

    def clean(self):
        # One level only: otherwise two components could hide each other.
        other = self.ignored_if_present
        if not other:
            return
        if other.pk == self.pk:
            error = "A component cannot be ignored because of itself."
        elif other.ignored_if_present_id:
            error = f"{other} is itself ignored when another component is present."
        elif self.pk and self.hides.exists():
            error = f"{self.hides.first()} is already ignored when this component is present."
        else:
            return
        raise ValidationError({"ignored_if_present": error})

    def audit_fields(self):
        return {
            "name": self.name,
            "active": self.is_active,
            "ignored if present": str(self.ignored_if_present or ""),
            "contains code of": "; ".join(map(inclusion_text, self.includes)),
            "detectors": ", ".join(str(detector) for detector in self.detectors.all()),
        }


class LoadedName(models.Model):
    """Entry of a catalog file already seen: its component was created, or left out.

    It stays when the component is renamed or deleted.
    """

    name = models.CharField(max_length=100, unique=True)  # in lower case

    def __str__(self):
        return self.name


class Detector(models.Model):
    class Type(models.TextChoices):
        PACKAGE = "package", "Package"
        COMMAND = "command", "Command"
        DOCKER = "docker", "Docker image"
        HTTP = "http", "HTTP request"

    component = models.ForeignKey(Component, on_delete=models.CASCADE, related_name="detectors")
    type = models.CharField(max_length=10, choices=Type, default=Type.PACKAGE)
    target = models.CharField(max_length=500, help_text="Package, command, image or address.")
    pattern = models.CharField(
        "version pattern",
        max_length=300,
        blank=True,
        help_text="Regular expression; its first group is the version. By default, the first "
        "number such as 1.2 or 1.2.3. Required for HTTP, not used for packages.",
    )
    container_command = models.CharField(
        max_length=300,
        blank=True,
        help_text="Docker only: run in the container when its tag and label have no version.",
    )

    class Meta:
        ordering = ["pk"]
        constraints = [
            models.UniqueConstraint(
                fields=["component", "type", "target"], name="detector_unique_target"
            )
        ]

    def __str__(self):
        extra = [text for text in (self.pattern, self.container_command) if text]
        return " | ".join([f"{self.type}: {self.target}", *extra])

    def clean(self):
        errors = {}
        if self.target and (error := target_error(self.type, self.target)):
            errors["target"] = error
        if self.pattern and self.type == self.Type.PACKAGE:
            errors["pattern"] = "Not used for a package."
        elif self.pattern and not is_valid_pattern(self.pattern):
            errors["pattern"] = "This is not a valid regular expression."
        elif not self.pattern and self.type == self.Type.HTTP:
            errors["pattern"] = "Required for an HTTP request."
        if self.container_command and self.type != self.Type.DOCKER:
            errors["container_command"] = "Only used for a Docker image."
        elif self.container_command and not is_valid_container_command(self.container_command):
            errors["container_command"] = "Enter a command on one line, with matching quotes."
        if errors:
            raise ValidationError(errors)
