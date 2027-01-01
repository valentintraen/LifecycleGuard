"""The demonstration: only fictional, only in an empty database, and never the real installation."""

import os
import re
import subprocess
from datetime import timedelta
from io import StringIO
from ipaddress import ip_address, ip_network

import pytest
from django.apps import apps
from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db import transaction
from django.utils import timezone, translation

from catalog.models import Component
from collect.models import Installation, PinReading
from config.language import tr
from demo import data, seed
from discovery.models import Sighting, SourceReading
from exemptions.models import Exemption
from inventory.models import Server, SSHProfile, Tag
from jobs.models import Job
from lifecycle.models import Import, Product
from notify.models import Delivery
from notify.services import site_url
from scores.models import Epss, EpssFile
from system.models import Updates
from system.services import new_version
from vulns.models import CheckedPackage
from vulns.rules import RULES

from .test_dashboards import add  # noqa: F401
from .test_dashboards import install as put

FOLDER = settings.BASE_DIR / "demo"
SCRIPT = (FOLDER / "demo.sh").read_text()


@pytest.fixture
def empty(db, monkeypatch):
    """As after the first start of a new installation."""
    monkeypatch.setenv("DEMO_PASSWORD", "Example-password-1")
    call_command("load_catalog", stdout=StringIO())


@pytest.fixture
def demonstration(empty):
    seed.create()


def rows():
    fields = "server__name", "server__release", "component__name", "version", "last_seen"
    found = Installation.objects.order_by(*fields).values_list(*fields[:-1], "ended_at")
    return [(*row, ended is None) for *row, ended in found]


def test_everything_is_fictional(demonstration):
    assert Server.objects.count() == 50 and not SSHProfile.objects.exists()
    for server in Server.objects.all():
        assert server.name.endswith(".example.com")
        assert ip_address(server.address) in ip_network("192.0.2.0/24")


def test_what_it_shows(demonstration):
    installed = Installation.objects.filter(ended_at=None)
    installed = set(installed.values_list("component__name", flat=True))
    systems = {name for name, *_ in data.SYSTEMS.values()}
    assert installed == {"linux_kernel", *systems, *data.PACKAGES, *data.OTHERS}
    assert len(installed) == 50
    assert Installation.objects.exclude(ended_at=None).exists()  # in the history of a server
    assert Tag.objects.exclude(expression="").count() == 8
    assert any(server.tags.count() >= 3 for server in Server.objects.all())
    states = set(Server.objects.values_list("connection_status", flat=True))
    assert {"ok", "unreachable", "host_key_changed"} <= states
    without = get_user_model().objects.filter(tags=None).exclude(role="admin")
    assert {user.username for user in without} == {"jo", "kim"}


def test_the_same_each_time(empty):
    found = []
    for _ in range(2):
        with transaction.atomic():
            seed.create()
            found.append(rows())
            transaction.set_rollback(True)
    assert found[0] == found[1]


@pytest.mark.parametrize("what", ["user", "server", "tag", "component", "contact"])
def test_a_database_with_something_is_refused(empty, what):
    if what == "user":
        get_user_model().objects.create(username="someone")
    elif what == "server":
        Server.objects.create(name="web-1.example.com", address="192.0.2.1")
    elif what == "tag":
        Tag.objects.create(name="Example")
    elif what == "component":
        Component.objects.create(name="mine")
    else:
        apps.get_model("notify", "Contact").objects.create(name="Example")
    before = Server.objects.count()
    with pytest.raises(seed.NotEmpty):
        seed.create()
    assert Server.objects.count() == before and seed.main("check") == 2


def test_only_public_tables_are_kept():
    """Never a server, a component, an account, a setting or the audit log."""
    tables = (FOLDER / "tables.txt").read_text().split()
    models = {model._meta.db_table: model for model in apps.get_models()}
    assert tables and set(tables) <= models.keys()
    for table in tables:
        assert models[table]._meta.app_label in {"lifecycle", "scores", "nvd", "matching", "vulns"}
        targets = {field.related_model for field in models[table]._meta.fields} - {None}
        assert {model._meta.db_table for model in targets} <= set(tables), table


def test_the_script_never_touches_another_project():
    calls = re.findall(r"^.*docker compose .*$", SCRIPT.replace("\\\n", ""), re.MULTILINE)
    calls = [line for line in calls if not line.strip().startswith("#")]
    assert len(calls) == 1 and '--project-name "$PROJECT"' in calls[0]
    assert "readonly PROJECT=lifecycleguard-demo\n" in SCRIPT
    assert "prune" not in SCRIPT and "docker volume rm" not in SCRIPT


def test_the_script_without_a_command_does_nothing():
    found = subprocess.run([FOLDER / "demo.sh"], capture_output=True, text=True)
    assert found.returncode == 1 and "demo/demo.sh down" in found.stdout


def test_the_script_shares_nothing_with_the_shell(tmp_path):
    """A whole `up` with a program that only writes how it was called, in the place of Docker."""
    tools, calls = tmp_path / "tools", tmp_path / "calls"
    tools.mkdir()
    (tools / "docker").write_text(f'#!/bin/sh\n{{ echo "ARGS $*"; env; }} >> {calls}\n')
    (tools / "docker").chmod(0o755)
    real = "secret-of-a-real-installation"
    names = set(re.findall(r"\$\{([A-Z_]+)", (settings.BASE_DIR / "compose.yaml").read_text()))
    assert {"SECRET_KEY", "ENCRYPTION_KEY", "DB_PASSWORD", "SITE_HOST"} <= names
    values = dict.fromkeys([*names, "COMPOSE_PROJECT_NAME", "COMPOSE_FILE"], real)
    values |= {"PATH": f"{tools}:{os.environ['PATH']}", "XDG_CACHE_HOME": str(tmp_path)}
    found = subprocess.run([FOLDER / "demo.sh", "up"], env=values, capture_output=True, text=True)
    assert found.returncode == 0, found.stderr
    written = calls.read_text()
    composed = [call[8:] for call in written.split("ARGS ") if call.startswith("compose ")]
    assert len(composed) > 10 and "demo.seed finish" in written
    assert all(call.startswith("--project-name lifecycleguard-demo ") for call in composed)
    assert not any(real in call for call in composed)
    password = re.search(
        r"^DEMO_PASSWORD=(.+)$", (tmp_path / "lifecycleguard-demo/env").read_text(), re.M
    )[1]
    assert password not in "".join(re.findall(r"^ARGS .*$", written, re.M))
    assert f"DEMO_PASSWORD={password}" in written  # given another way


def test_no_file_of_the_machine_is_mounted():
    """Neither private/, whose names would be in the pictures, nor the folder of the backups."""
    compose = (FOLDER / "compose.yaml").read_text()
    services = dict(
        re.findall(r"^  (\w+):\n((?:    .*\n|\n)+)", compose.partition("\nnetworks:")[0], re.M)
    )
    assert "volumes: !override []" in services["migrate"]
    assert 'volumes: !override ["worker-tmp:/tmp"]' in services["worker"]


def test_no_way_out():
    """`entry` is only the one of the proxy: Docker publishes no port on an internal network."""
    compose = (FOLDER / "compose.yaml").read_text()
    assert "networks: !override [worker-db]" in compose
    assert re.search(r"\n  front:\n    internal: true\n", compose)
    assert '"127.0.0.1:${DEMO_PORT:-8443}:443"' in compose and compose.count("entry") == 2


def test_the_versions_are_written_from_the_oldest():
    """`RECENT` is for an old version: a server that was updated keeps the date of its update."""
    for name, version in data.RECENT:
        assert data.OTHERS[name][2][0] == version


def test_the_warnings_agree_with_each_other(demonstration, monkeypatch):
    """The QA of the 1.0.0 saw two dates and two times for the same thing."""
    monkeypatch.setenv("DEMO_PORT", "9443")
    now = timezone.now()
    Import.objects.create(succeeded_at=now, generated_at=now)
    Product.objects.create(name="example", label="Example", confirmed_at=now, published_at=now)
    seed._messages(now)
    seed._old_data(now)
    stored, product = Import.objects.get(), Product.objects.get(name="example")
    assert product.confirmed_at == stored.succeeded_at < now - timedelta(days=7)
    assert product.published_at == stored.generated_at
    job = Job.objects.get(type="eol_import", status="failed")
    assert job.created_at == job.started_at == job.finished_at
    dates = list(Delivery.objects.order_by("pk").values_list("created_at", flat=True))
    assert len(dates) == 6 and dates == sorted(dates)  # the lists follow the keys
    assert site_url("/cves/") == "https://localhost:9443/cves/"  # not the port 443


def test_what_is_not_collected_was_not_read_today(demonstration):
    """Its pins and its suggestions have the age of its last collection."""
    last = {}
    for job in Job.objects.filter(type="collect", status="done").order_by("started_at"):
        last[job.server_id] = job.finished_at
    readings = [*PinReading.objects.all(), *SourceReading.objects.all()]
    assert len(readings) > 50
    for row in readings:
        assert row.read_at <= last[row.server_id], row
    for row in Sighting.objects.all():
        assert row.seen_at <= last[row.server_id], row
    old = timezone.now() - timedelta(days=20)
    assert PinReading.objects.filter(read_at__lt=old).exists()


def test_what_the_script_invents_is_translated(demonstration):
    """Its reasons are those of the application, so they follow the language of the person."""
    found = {item["reason"] for job in Job.objects.all() for item in job.unknown}
    found |= set(Job.objects.exclude(message="").values_list("message", flat=True))
    assert len(found) > 5
    for language in ("fr", "es"):
        with translation.override(language):
            assert [text for text in found if tr(text) == text] == []


@pytest.fixture
def three(add):  # noqa: F811
    """Three software of a distribution, each with a CVE of medium priority."""
    names = {"origin": "package", "provider": "distribution", "source_version": "1.0-1"}
    server, now = add("web-1", {}), timezone.now()
    EpssFile.objects.create(imported_at=now, published_at=now)
    for number, name in enumerate(("tool", "other", "third"), 1):
        put(server, name, "1.0-1", **names, source_package=name)
        dates = dict.fromkeys(("seen_at", "imported_at", "dated_at"), now)
        package = CheckedPackage.objects.create(
            release="debian:trixie", package=name, version="1.0-1", rules=RULES, **dates
        )
        cve = f"CVE-2026-000{number}"
        package.findings.create(cve=cve, kind="open", is_minor=False, opened_at=now)
        Epss.objects.create(cve=cve, score=0.01, percentile=0.9)


def test_three_cves_are_marked(three, admin):
    seed._marks(admin)
    assert Exemption.objects.count() == 3
    assert Exemption.objects.values("reason").distinct().count() == 3


def test_a_mark_that_cannot_be_made_stops_the_script(three, admin):
    Epss.objects.all().delete()
    with pytest.raises(RuntimeError, match="not concerned"):
        seed._marks(admin)


def test_every_server_was_asked_for_the_whole_catalog(demonstration):
    """The catalog is loaded now, and the collections are older: they would all look incomplete."""
    from dashboards import services
    from dashboards.fleet import Fleet

    assert services.missing(Fleet()).outdated == 0


def test_the_warning_about_a_new_version_is_displayed(demonstration):
    """It disappears when the version of the application reaches the fictional one."""
    seed._old_data(timezone.now())
    assert Updates.objects.exists() and new_version()
