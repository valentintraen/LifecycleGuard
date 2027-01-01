"""Everything that comes from others is cited in THIRD_PARTY.md, with a link and a license."""

import re
import tomllib

import pytest
from django.conf import settings

from vulns.sources import DATABASES

from .test_ci import actions_of, ci_files, images
from .test_modules import IMPORTERS

ROOT = settings.BASE_DIR
TEXT = (ROOT / "THIRD_PARTY.md").read_text()
ROW = r"^\| \[`?{name}`?\]\(https://[^)]+\)[^|]* \| [^|]+ \| [^|]*\w{{3}}[^|]* \|$"
IN_LIST = r"\[{name}\]\(https://[^)]+\) \([A-Za-z0-9.\- ]+\)"
LOCK = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
PACKAGES = sorted({row["name"] for row in LOCK} - {"lifecycleguard"})
USES = [text for path in ci_files() for text in actions_of(path.read_text())]
ACTIONS = sorted({text.partition("@")[0] for text in USES if not text.startswith("./")})
HOST = re.compile(r'"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:/[^"]*)?"')
FILE = re.compile(r"\.(html|py|json|zip|gz|csv|xml|toml|sh|com)$")  # and example.com


def is_cited(name):
    name = re.escape(name)
    return re.search(ROW.format(name=name), TEXT, re.M) or re.search(
        IN_LIST.format(name=name), TEXT
    )


@pytest.mark.parametrize("name", PACKAGES)
def test_every_package_is_cited(name):
    assert is_cited(name), (
        f"Add {name} to THIRD_PARTY.md: role, link, and license read at its source"
    )


@pytest.mark.parametrize("name", ACTIONS)
def test_every_action_is_cited(name):
    assert is_cited(name)


@pytest.mark.parametrize("name", sorted({image.partition(":")[0] for _, image in images()}))
def test_every_image_is_cited(name):
    assert is_cited(name)


def test_every_site_that_the_worker_reads_is_cited():
    """Only these modules use config_store.internet, with the webhooks: see test_modules.py."""
    found = {base.host for base in DATABASES}
    for path in [file for name in IMPORTERS for file in (ROOT / name).glob("*.py")]:
        found |= {host for host in HOST.findall(path.read_text()) if not FILE.search(host)}
        found |= set(re.findall(r'^\w*HOST\w* = "([^"]+)"', path.read_text(), re.M))
    assert {"nvd.nist.gov", "endoflife.date", "epss.empiricalsecurity.com"} <= found
    assert [host for host in sorted(found) if f"`{host}`" not in TEXT] == []


@pytest.mark.parametrize("base", DATABASES, ids=lambda base: base.key)
def test_every_database_has_its_own_license(base):
    """OSV publishes many sources, each one with its license."""
    name = {"redhat": "Red Hat security data", "debian": "Debian security tracker"}
    assert is_cited(name.get(base.key, base.label)), f"Add {base.label} to THIRD_PARTY.md"


def test_nothing_is_cited_that_is_no_longer_used():
    rows = re.findall(r"^\| \[`?([\w./-]+)`?\]\(https://[^)]+\) \|", TEXT, re.M)
    used = {*PACKAGES, *ACTIONS, *(image.partition(":")[0] for _, image in images())}
    listed = re.findall(IN_LIST.format(name="([^\\]]+)"), TEXT)
    others = {"Chromium", "Rocky Linux", "AlmaLinux", "EPSS", "OSV", "GitHub", "libpq", "OpenSSL"}
    others |= {"OpenLDAP", "keyutils", "Pillow"}  # Pillow: only for demo/captures.py
    assert (set(rows) | set(listed)) - used <= others


def test_the_notices():
    readme = (ROOT / "README.md").read_text()
    notice = "This product uses data from the NVD but is not endorsed or certified by the NVD."
    assert notice in TEXT and notice in readme and "THIRD_PARTY.md" in readme
    assert "endorses, certifies or" in TEXT and "None of them endorses" in readme
    assert "Copyright 2020 endoflife.date contributors" in TEXT
    assert "The above copyright notice and this permission notice shall be included" in TEXT
    assert "MITRE hereby grants you a perpetual" in TEXT and "The MITRE Corporation" in TEXT


def test_the_image_has_the_notices():
    lines = (ROOT / ".dockerignore").read_text().splitlines()
    assert {"!LICENSE", "!THIRD_PARTY.md"} <= set(lines)
