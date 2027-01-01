"""Migration 0006: package names of other systems are added to unchanged components only."""

import importlib

import pytest
from django.apps import apps
from django.conf import settings
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

from audit.models import AuditEntry
from catalog.loader import parse
from catalog.models import Component, Detector

# As loaded from the starter catalog before the correction.
FORMER = {
    "valkey": [("docker", "valkey", "valkey-server --version"), ("package", "valkey", "")],
    "django-admin": [
        ("command", "/usr/local/bin/django-admin --version", ""),
        ("package", "python3-django", ""),
    ],
    "ffmpeg": [("package", "ffmpeg", "")],
    "prometheus_node_exporter": [
        ("command", "/usr/local/bin/node_exporter/node_exporter --version", ""),
        ("package", "prometheus-node-exporter", ""),
    ],
    "roundcube": [("package", "roundcube-core", "")],
}
ADDED = {
    "valkey": "valkey-server",
    "django-admin": "python3-django[0-9]*",
    "ffmpeg": "ffmpeg-free",
    "prometheus_node_exporter": "node-exporter",
    "roundcube": "roundcubemail",
}


def component(name, detectors, **fields):
    created = Component.objects.create(name=name, **fields)
    for type_, target, command in detectors:
        created.detectors.create(type=type_, target=target, container_command=command)
    return created


def state():
    components = list(Component.objects.order_by("pk").values())
    for component in components:
        del component["detection_changed_at"]  # a new detector changes it
    return components, list(Detector.objects.order_by("pk").values())


def upgrade():
    migration = importlib.import_module("catalog.migrations.0006_package_names")
    migration.add_names(apps, None)


@pytest.mark.django_db
def test_names_are_added_once():
    for name, detectors in FORMER.items():
        component(name, detectors, is_active=False)
    components, before = state()
    upgrade()
    after = state()
    assert after[0] == components and after[1][: len(before)] == before
    added = [(row["component_id"], row["type"], row["target"]) for row in after[1][len(before) :]]
    assert added == [(row["id"], "package", ADDED[row["name"]]) for row in components]
    entries = AuditEntry.objects.order_by("pk")
    assert [entry.object_name for entry in entries] == list(ADDED)
    assert entries[0].action == "component updated" and entries[0].author is None
    assert entries[0].details == {"detector added": "package: valkey-server"}
    upgrade()
    assert state() == after and entries.count() == 5


@pytest.mark.django_db
def test_upgraded_component_is_the_same_as_a_new_one():
    for name, detectors in FORMER.items():
        component(name, detectors)
    upgrade()
    starter = parse((settings.BASE_DIR / "catalog" / "starter.toml").read_text())
    for name in ADDED:
        current = Component.objects.get(name=name).detectors.all()
        assert {str(row) for row in current} == {str(row) for row in starter[name].detectors}


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("name", "detectors"),
    [
        ("ffmpeg", []),
        ("ffmpeg", [("package", "my-ffmpeg", "")]),
        ("ffmpeg", [("package", "ffmpeg", ""), ("package", "my-ffmpeg", "")]),
        ("ffmpeg", [("command", "ffmpeg", "")]),
        ("valkey", [("package", "valkey", "")]),
        ("valkey", [("docker", "valkey", "my-command"), ("package", "valkey", "")]),
        ("FFmpeg", FORMER["ffmpeg"]),  # renamed
        ("my ffmpeg", FORMER["ffmpeg"]),
    ],
)
def test_what_a_user_changed_is_kept(name, detectors):
    component(name, detectors)
    before = state()
    upgrade()
    assert state() == before and not AuditEntry.objects.exists()


@pytest.mark.django_db
def test_changed_pattern_is_kept():
    component("valkey", FORMER["valkey"]).detectors.filter(type="docker").update(pattern="(1)")
    before = state()
    upgrade()
    assert state() == before


@pytest.mark.django_db
def test_new_installation_and_deleted_component():
    upgrade()
    assert state() == ([], []) and not AuditEntry.objects.exists()
    call_command("load_catalog", verbosity=0)
    Component.objects.filter(name="ffmpeg").delete()
    before = state()
    upgrade()
    call_command("load_catalog", verbosity=0)
    assert state() == before


@pytest.mark.django_db
def test_upgrade_with_the_migrations():
    def migrate(name):
        """Return the component model of that time."""
        executor = MigrationExecutor(connection)
        return executor.migrate([("catalog", name)]).apps.get_model("catalog", "Component")

    former = migrate("0005_system_detectors").objects.create(name="ffmpeg")
    former.detectors.create(type="package", target="ffmpeg")
    migrate("0006_package_names")
    targets = Detector.objects.order_by("pk").values_list("target", flat=True)
    assert list(targets) == ["ffmpeg", "ffmpeg-free"]
