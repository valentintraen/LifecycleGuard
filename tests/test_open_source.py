"""The files for those who contribute from outside."""

import re

import pytest
from django.conf import settings

ROOT = settings.BASE_DIR
PAGES = ["SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "demo/README.md"]
FORMS = [".github/pull_request_template.md", ".github/ISSUE_TEMPLATE/defect.yml"]
FORMS += [".github/ISSUE_TEMPLATE/idea.yml", ".github/ISSUE_TEMPLATE/private_contact.yml"]


@pytest.mark.parametrize("name", [*PAGES, "docs/installation.md", "docs/ssh-account.md"])
def test_the_links_lead_somewhere(name):
    path = ROOT / name
    for link in re.findall(r"\]\(([^)]+)\)", path.read_text()):
        if link.startswith("http"):
            continue
        file, _, anchor = link.partition("#")
        target = (path.parent / file).resolve() if file else path
        assert target.is_file(), link
        if anchor:
            titles = re.findall(r"^#+ (.*)$", target.read_text(), re.M)
            places = {re.sub(r"[^\w -]", "", it).lower().replace(" ", "-") for it in titles}
            assert anchor in places, link


@pytest.mark.parametrize("name", FORMS)
def test_each_form_reminds_what_never_to_paste(name):
    text = (ROOT / name).read_text().lower()
    assert all(word in text for word in ("public", "secret", "internal address", "organization"))
    assert "real server" in text or "name of a server" in text


def test_no_personal_address():
    """The private report of GitHub needs none."""
    for name in [*PAGES, *FORMS, ".github/ISSUE_TEMPLATE/config.yml"]:
        assert not re.search(r"[\w.+-]+@[\w-]+\.\w+", (ROOT / name).read_text()), name


def test_a_vulnerability_never_starts_in_an_issue():
    text = (ROOT / ".github/ISSUE_TEMPLATE/config.yml").read_text()
    assert "blank_issues_enabled: false" in text and "/security" in text


def test_the_other_way_to_report_one_can_be_used():
    """Without the button of GitHub: a form with nothing to write, so nothing to reveal."""
    link = re.search(r"issues/new\?template=([\w.]+)", (ROOT / "SECURITY.md").read_text())
    form = (ROOT / ".github/ISSUE_TEMPLATE" / link[1]).read_text()
    assert set(re.findall(r"- type: (\w+)", form)) == {"markdown", "checkboxes"}
    assert "write nothing about the vulnerability" in form
