"""What the README states must stay true."""

import re
import tomllib

import pytest
from django.conf import settings

from catalog.loader import parse
from lifecycle import feed as eol
from nvd import feed as nvd
from scores import feed as epss
from system import releases
from vulns.sources import DATABASES

README = (settings.BASE_DIR / "README.md").read_text()


def test_number_of_supplied_components():
    supplied = parse((settings.BASE_DIR / "catalog" / "starter.toml").read_text())
    number, examples = re.search(
        r"\*\*(\d+) components are supplied\*\*.*?example (.+)\.", README
    ).groups()
    names = re.findall(r"`(\w+)`", examples)
    products = parse((settings.BASE_DIR / "catalog" / "products.toml").read_text())
    assert f"{len(products)} products of endoflife.date" in README
    assert int(number) == len(supplied) and len(names) == 5 and set(names) <= set(supplied)


def test_the_network_flows_name_every_site():
    flows = README.partition("## Network flows")[2].partition("\n## ")[0]
    hosts = {eol.HOST, nvd.HOST, epss.HOST, releases.HOST, *(row.host for row in DATABASES)}
    assert len(hosts) >= 6 and all(f"| `{host}` | TCP 443 |" in flows for host in hosts)


# What each tool of the CI contacts by itself, read in its code or its answers on 2026-12-30.
SITES = {
    "gitleaks": ["ghcr.io"],
    "grype": ["grype.anchore.io", "docker.io"],
    "pip-audit": ["pypi.org"],
    "playwright": ["cdn.playwright.dev", "playwright.download.prss.microsoft.com"],
    "setup-uv": ["releases.astral.sh", "github.com"],
}


def test_the_network_flows_name_the_sites_of_the_ci():
    flows = README.partition("### For the CI and the development only")[2].partition("\n## ")[0]
    github = settings.BASE_DIR / ".github"
    listed = (github / "tools/compose.yaml").read_text()
    tools = re.findall(r"^  ([\w-]+):\n    image:", listed, re.M)
    assert tools and set(tools) <= set(SITES), "a new tool: which sites does it contact?"
    workflow = (github / "workflows/ci.yml").read_text()
    for tool, sites in SITES.items():
        assert tool in tools or tool in workflow, f"{tool} is no longer used"
        assert all(f"`{site}`" in flows for site in sites), tool


@pytest.mark.parametrize("image", ["python:", "postgres:", "caddy:"])
def test_the_images_are_those_of_the_stack(image):
    files = [(settings.BASE_DIR / name).read_text() for name in ("compose.yaml", "Dockerfile")]
    [used] = set(re.findall(rf"(?:image: |FROM )({image}[^\s@]+)", "\n".join(files)))
    assert f"`{used}`" in README


def test_the_links_lead_somewhere():
    links = re.findall(r"\]\(([^)]+)\)", README)
    links = [link for link in links if not link.startswith("http")]
    assert links
    for link in links:
        name, _, place = link.partition("#")
        path = settings.BASE_DIR / (name or "README.md")
        assert path.is_file(), link
        if place:
            titles = re.findall(r"^#+ (.+)$", path.read_text(), re.MULTILINE)
            places = {re.sub(r"[^\w -]", "", it).lower().replace(" ", "-") for it in titles}
            assert place in places, link


def test_the_version_is_the_one_of_the_application():
    project = tomllib.loads((settings.BASE_DIR / "pyproject.toml").read_text())["project"]
    number, candidate = re.search(r"\*\*Version ([\d.]+)(?: (rc\d+))?\*\*", README).groups()
    assert project["version"] == number + (candidate or "")
