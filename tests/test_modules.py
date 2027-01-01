"""Rules between applications, described in docs/architecture.md."""

import ast

import pytest
from django.apps import apps
from django.conf import settings

ROOT = settings.BASE_DIR
APPS = {config.name for config in apps.get_app_configs() if config.path.startswith(str(ROOT))}
APPS = {name for name in APPS if (ROOT / name).is_dir()} | {"config"}
IMPORTERS = ("lifecycle", "nvd", "scores", "system", "vulns")
FILES = sorted(file for name in APPS for file in (ROOT / name).rglob("*.py"))


def imported_modules(file):
    for node in ast.walk(ast.parse(file.read_text())):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            yield node.module
            yield from (f"{node.module}.{alias.name}" for alias in node.names)


@pytest.mark.parametrize("file", FILES, ids=lambda file: str(file.relative_to(ROOT)))
def test_views_are_not_imported_by_another_application(file):
    """Shared code has its own module. Only config/urls.py names the views of the others."""
    if file == ROOT / "config" / "urls.py":
        return
    own = file.relative_to(ROOT).parts[0]
    forbidden = {f"{name}.views" for name in APPS - {own}}
    assert not forbidden & set(imported_modules(file))


def test_only_the_import_job_can_reach_the_internet():
    """Views and commands must not: only the worker runs the jobs."""
    clients = {
        "http.client",
        "urllib.request",
        "requests",
        "httpx",
        "config_store.internet.download",
        "config_store.internet.fetch",
        "config_store.internet.save",
        "config_store.internet.send",
    }
    users = {str(file.relative_to(ROOT)) for file in FILES if clients & set(imported_modules(file))}
    users.remove("config/healthcheck.py")  # only calls its own container
    importers = {f"{name}/importer.py" for name in IMPORTERS}
    assert users == {"config_store/internet.py", "notify/sender.py", *importers}


def test_the_import_is_only_given_to_the_queue():
    users = {str(file.relative_to(ROOT)) for file in FILES if "importer" in file.read_text()}
    assert users == {f"{name}/apps.py" for name in IMPORTERS}
