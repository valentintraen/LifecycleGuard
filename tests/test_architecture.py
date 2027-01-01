"""What docs/architecture.md states about the applications must stay true."""

import ast
import re

from django.conf import settings

ROOT = settings.BASE_DIR


def imported(path):
    """First words of the absolute imports of a file, those inside the functions included."""
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and not node.level:
            yield node.module.partition(".")[0]
        elif isinstance(node, ast.Import):
            yield from (name.name.partition(".")[0] for name in node.names)


def test_table_of_the_applications():
    text = (ROOT / "docs" / "architecture.md").read_text().partition("## 2. Modules")[2]
    rows = re.findall(r"^\| `(\w+)` \|.*\| ([^|]*) \|$", text.partition("\n## ")[0], re.MULTILINE)
    documented = {name: set(re.findall(r"`(\w+)`", needs)) for name, needs in rows}
    apps = {path.parent.name for path in ROOT.glob("*/__init__.py")} - {"tests"}
    real = {
        app: {
            name
            for path in (ROOT / app).rglob("*.py")
            if "migrations" not in path.parts
            for name in imported(path)
            if name in apps - {app}
        }
        for app in apps
    }
    assert documented == real
