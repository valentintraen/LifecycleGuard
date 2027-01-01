"""Correct the system detectors loaded from the starter catalog before commit 8e8e258.

On another system they ended with the exit status 1, which is now *unknown* instead of *absent*.
The commands are copied here, because the starter catalog can change again.
"""

from django.db import migrations

# Name of the component, and ID in /etc/os-release.
SYSTEMS = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "rhel": "rhel",
    "rocky_linux": "rocky",
    "almalinux": "almalinux",
}
FORMER = '. /etc/os-release && [ "$ID" = {} ] && echo "$VERSION_ID"'
CURRENT = '. /etc/os-release && if [ "$ID" = {} ]; then echo "$VERSION_ID"; fi'


def update_commands(apps, schema_editor):
    """Only a component with its original name and the exact former command is changed."""
    Detector = apps.get_model("catalog", "Detector")
    AuditEntry = apps.get_model("audit", "AuditEntry")
    for name, system in SYSTEMS.items():
        former, current = FORMER.format(system), CURRENT.format(system)
        detectors = Detector.objects.filter(component__name=name, type="command")
        # A component cannot have the same command twice.
        if detectors.filter(target=current).exists():
            continue
        if detectors.filter(target=former).update(target=current):
            AuditEntry.objects.create(
                action="component updated",
                object_type="component",
                object_name=name,
                details={"command": [former, current]},
            )


class Migration(migrations.Migration):

    dependencies = [
        ("audit", "0001_initial"),
        ("catalog", "0004_ignored_if_present"),
    ]

    operations = [migrations.RunPython(update_commands, migrations.RunPython.noop)]
