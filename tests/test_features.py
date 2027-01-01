"""docs/features.md names every page of the menu, with the role that it really needs."""

import re

import pytest
from django.conf import settings
from django.urls import resolve, reverse

from config.navigation import ADMINISTRATION, DASHBOARDS

TEXT = (settings.BASE_DIR / "docs/features.md").read_text()
PARTS = re.split(r"^#{2,3} ", TEXT, flags=re.M)
ENTRIES = [(label, page) for _, rows in [*DASHBOARDS, *ADMINISTRATION] for label, page, *_ in rows]
# Described together, or in a part with another title.
TITLES = {
    "server_list": "All servers",
    "tag_list": "Tags",
    "component_list": "Components and detectors",
    "suggestion_list": "Discovery",
    "eol_list": "Products of the ends of life",
    "cve_data": "Public data",
    "nvd_data": "Public data",
    "score_data": "Public data",
    "dashboard_eol": "End of life by software",
}


@pytest.mark.parametrize(("label", "page"), ENTRIES)
def test_every_page_has_its_part_and_its_role(label, page):
    title = TITLES.get(page, label)
    [part] = [text for text in PARTS if text.lower().startswith(title.lower())]
    assert label.lower() in part.lower()
    role = resolve(reverse(page)).func.required_role
    assert part.partition("**Role**: ")[2].startswith(str(role.value)), role


@pytest.mark.parametrize(
    ("title", "name"),
    [
        ("Collect the servers", "server_collect"),
        ("Close an installation", "installation_close"),
        ("Mark a CVE as not concerned", "installation_mark"),
        ("Suspend or decommission", "server_decommission"),
    ],
)
def test_the_actions_out_of_the_menu_have_their_role(title, name):
    [part] = [text for text in PARTS if text.startswith(title)]
    role = resolve(reverse(name, args=[1])).func.required_role
    assert part.partition("**Role**: ")[2].startswith(str(role.value)), role


def test_every_part_says_how_and_what_it_does_not_do():
    parts = [text for text in PARTS if "**Role**: " in text]
    assert len(parts) > 25
    for text in parts:
        assert all(line in text for line in ("**Why**: ", "**Use**: ", "**Limits**:")), (
            text.partition("\n")[0]
        )


@pytest.mark.parametrize("link", re.findall(r"\]\(([^)]+)\)", TEXT))
def test_the_links_lead_somewhere(link):
    path, _, anchor = link.partition("#")
    assert not path or (settings.BASE_DIR / "docs" / path).is_file()
    if anchor:
        text = (settings.BASE_DIR / "docs" / path).read_text() if path else TEXT
        titles = re.findall(r"^#+ (.*)$", text, re.M)
        assert anchor in {re.sub(r"[^\w -]", "", it).lower().replace(" ", "-") for it in titles}


def test_the_pictures_are_used_and_small():
    """Made by demo/captures.py: 16:9, and light enough to be read on GitHub."""
    folder = settings.BASE_DIR / "docs/images"
    shown = TEXT + (settings.BASE_DIR / "README.md").read_text()
    for path in folder.iterdir():
        assert f"images/{path.name}" in shown, path.name
        if path.suffix == ".gif":
            assert path.stat().st_size < 5_000_000
        else:
            header = path.read_bytes()[:24]
            assert (header[16:20], header[20:24]) == ((1920).to_bytes(4), (1080).to_bytes(4))
            assert path.stat().st_size < 400_000, path.name  # with their exact colors
