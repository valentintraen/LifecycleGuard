"""Add the package names of other systems to components loaded from the starter catalog.

Without them, an installed package was reported as absent. The values are copied here, because the
starter catalog can change again.
"""

from django.db import migrations

# Name of the component: former detectors (type, target, command run in the container), new package.
NAMES = {
    "valkey": (
        {("docker", "valkey", "valkey-server --version"), ("package", "valkey", "")},
        "valkey-server",
    ),
    "django-admin": (
        {
            ("command", "/usr/local/bin/django-admin --version", ""),
            ("package", "python3-django", ""),
        },
        "python3-django[0-9]*",
    ),
    "ffmpeg": ({("package", "ffmpeg", "")}, "ffmpeg-free"),
    "prometheus_node_exporter": (
        {
            ("command", "/usr/local/bin/node_exporter/node_exporter --version", ""),
            ("package", "prometheus-node-exporter", ""),
        },
        "node-exporter",
    ),
    "roundcube": ({("package", "roundcube-core", "")}, "roundcubemail"),
}


def add_names(apps, schema_editor):
    """Only a component with its original name and exactly its former detectors is changed."""
    Component = apps.get_model("catalog", "Component")
    Detector = apps.get_model("catalog", "Detector")
    AuditEntry = apps.get_model("audit", "AuditEntry")
    for name, (former, package) in NAMES.items():
        component = Component.objects.filter(name=name).first()
        if component is None:
            continue
        rows = Detector.objects.filter(component=component)
        current = rows.values_list("type", "target", "container_command", "pattern")
        if set(current) != {(*detector, "") for detector in former}:
            continue
        Detector.objects.create(component=component, type="package", target=package)
        AuditEntry.objects.create(
            action="component updated",
            object_type="component",
            object_name=name,
            details={"detector added": f"package: {package}"},
        )


class Migration(migrations.Migration):

    dependencies = [
        ("audit", "0001_initial"),
        ("catalog", "0005_system_detectors"),
    ]

    operations = [migrations.RunPython(add_names, migrations.RunPython.noop)]
