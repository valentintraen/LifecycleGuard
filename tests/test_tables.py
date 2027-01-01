"""Below 640 px, each row of a table is a card: each value carries the name of its column."""

import re

import pytest
from django.conf import settings

from dashboards import columns
from inventory import search

TEMPLATES = settings.BASE_DIR / "templates"
SORTED = {
    "inventory/server_list.html": search.COLUMNS,
    "dashboards/software_list.html": columns.SOFTWARE,
    "dashboards/eol_board.html": columns.END_OF_LIFE,
    "dashboards/server_board.html": columns.SERVER_SOFTWARE,
    "dashboards/place_board.html": columns.places(False),
    "dashboards/cve_list.html": columns.CVE_LIST,
}
TABLES = [
    (str(path.relative_to(TEMPLATES)), table)
    for path in sorted(TEMPLATES.rglob("*.html"))
    for table in re.findall(r"<table.*?</table>", path.read_text(), re.S)
]
ROLES = {"table": "table", "thead": "rowgroup", "tbody": "rowgroup", "tr": "row", "td": "cell"}


def words(html):
    return re.sub(r"<[^>]*>", "", html).strip()


def test_every_table_is_found():
    assert len(TABLES) >= 24


@pytest.mark.parametrize(("name", "table"), TABLES)
def test_roles_are_written(name, table):
    """Some browsers forget them when the display of the elements changes."""
    for tag, role in ROLES.items():
        for attributes in re.findall(rf"<{tag}\b([^>]*)>", table):
            assert f'role="{role}"' in attributes, (tag, attributes)
    for attributes in re.findall(r"<th\b([^>]*)>", table):
        role = "columnheader" if 'scope="col"' in attributes else "rowheader"
        assert f'role="{role}"' in attributes


@pytest.mark.parametrize(("name", "table"), TABLES)
def test_every_value_has_the_name_of_its_column(name, table):
    # The two are translated alike: see tests/test_language.py.
    table = re.sub(r'{% translate "([^"]*)" %}', r"\1", table)
    head, body = table.split("</thead>")
    head = re.sub(  # see config.sorting
        r'{% sort_header "(\w+)" %}', lambda found: f"<th>{SORTED[name][found[1]].label}</th>", head
    )
    head = head.replace("<th>Detected</th>", "<th>{{ date_label }}</th>")
    columns = [words(cell) for cell in re.findall(r"<th\b.*?</th>", head, re.S)]
    if any("{{" in column for column in columns):
        columns = [column if "{{" not in column else "*" for column in columns]
    for row in re.findall(r"<tr\b.*?</tr>", body, re.S):
        cells = re.findall(r"<(?:td|th)\b(?:[^>{]|{{.*?}}|{%.*?%})*>", row)
        if any("colspan" in cell for cell in cells):
            continue
        labels = [re.search(r'data-label="([^"]*)"', cell) for cell in cells]
        assert all(labels), [cell for cell, label in zip(cells, labels, strict=True) if not label]
        labels = [label[1] if "{{" not in label[1] else "*" for label in labels]
        assert labels == columns


def test_long_dates_can_be_cut_on_a_small_screen():
    """The name of the column is on the same line: endoflife.date has long ones."""
    style = (settings.BASE_DIR / "static" / "style.css").read_text()
    assert ".date { white-space: normal; }" in style.split("@media (max-width: 40rem)")[1]
