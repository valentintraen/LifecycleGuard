"""Migration 0005: the system detectors loaded before 8e8e258 are corrected, and nothing else."""

import importlib

import pytest
from django.apps import apps
from django.core.management import call_command
from django.db import connection
from django.db.migrations.executor import MigrationExecutor

from audit.models import AuditEntry
from catalog.models import Component, Detector

SYSTEMS = {
    "debian": "debian",
    "ubuntu": "ubuntu",
    "rhel": "rhel",
    "rocky_linux": "rocky",
    "almalinux": "almalinux",
}


def old(system):
    return f'. /etc/os-release && [ "$ID" = {system} ] && echo "$VERSION_ID"'


def new(system):
    return f'. /etc/os-release && if [ "$ID" = {system} ]; then echo "$VERSION_ID"; fi'


def component(name, *commands, **fields):
    created = Component.objects.create(name=name, **fields)
    for command in commands:
        created.detectors.create(type="command", target=command, pattern="my (pattern)")
    return created


def state():
    components = list(Component.objects.order_by("pk").values())
    return components, list(Detector.objects.order_by("pk").values())


def upgrade():
    migration = importlib.import_module("catalog.migrations.0005_system_detectors")
    migration.update_commands(apps, None)


@pytest.mark.django_db
def test_former_commands_are_replaced_once():
    for name, system in SYSTEMS.items():
        component(name, old(system), "my-command", is_active=False)
    components, detectors = state()
    for detector in detectors:
        for system in SYSTEMS.values():
            if detector["target"] == old(system):
                detector["target"] = new(system)
    upgrade()
    assert state() == (components, detectors)  # only these five commands changed
    entries = AuditEntry.objects.order_by("pk")
    assert [entry.object_name for entry in entries] == list(SYSTEMS)
    entry = entries[0]
    assert (entry.author, entry.author_name) == (None, "")
    assert (entry.action, entry.object_type) == ("component updated", "component")
    assert entry.details == {"command": [old("debian"), new("debian")]}
    upgrade()
    assert state() == (components, detectors) and entries.count() == 5


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("name", "command"),
    [
        ("debian", old("debian") + " "),
        ("debian", old("debian").replace("&&", "&& ", 1)),
        ("debian", old("DEBIAN")),
        ("debian", old("ubuntu")),
        ("Debian servers", old("debian")),  # renamed
        ("Debian", old("debian")),  # renamed
        ("my component", old("debian")),
    ],
)
def test_what_a_user_changed_is_kept(name, command):
    component(name, command)
    before = state()
    upgrade()
    assert state() == before and not AuditEntry.objects.exists()


@pytest.mark.django_db
def test_another_type_of_detector_is_kept():
    component("debian").detectors.create(type="package", target=old("debian"))
    before = state()
    upgrade()
    assert state() == before


@pytest.mark.django_db
def test_new_command_already_present():
    component("debian", old("debian"), new("debian"))
    before = state()
    upgrade()  # a second identical detector would break the upgrade
    assert state() == before and not AuditEntry.objects.exists()


@pytest.mark.django_db
def test_deleted_component_does_not_come_back():
    call_command("load_catalog", verbosity=0)
    Component.objects.filter(name="debian").delete()
    upgrade()
    call_command("load_catalog", verbosity=0)
    assert not Component.objects.filter(name="debian").exists()


@pytest.mark.django_db
def test_new_installation():
    upgrade()
    assert state() == ([], []) and not AuditEntry.objects.exists()
    call_command("load_catalog", verbosity=0)
    before, entries = state(), AuditEntry.objects.count()
    for name, system in SYSTEMS.items():
        assert Detector.objects.get(component__name=name).target == new(system)
    upgrade()
    assert state() == before and AuditEntry.objects.count() == entries


@pytest.mark.django_db
def test_upgrade_with_the_migrations():
    """The real path, on a database stopped at the former version."""

    def migrate(name):
        """Return the component model of that time."""
        executor = MigrationExecutor(connection)
        return executor.migrate([("catalog", name)]).apps.get_model("catalog", "Component")

    former = migrate("0004_ignored_if_present")
    for name, command in (("debian", old("debian")), ("ubuntu", "my-command")):
        former.objects.create(name=name).detectors.create(type="command", target=command)
    migrate("0005_system_detectors")
    targets = Detector.objects.order_by("pk").values_list("target", flat=True)
    assert list(targets) == [new("debian"), "my-command"]
    assert AuditEntry.objects.count() == 1
