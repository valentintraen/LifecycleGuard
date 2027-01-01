"""The lists in a file (DSH-15): the same rows as the page, and what is not known in words."""

import csv
import io
import re
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from types import SimpleNamespace
from xml.etree import ElementTree

import pytest
from django.db import connection, transaction
from django.utils import timezone, translation

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.models import Component
from collect.models import Installation, Pin, PinReading
from config import files
from config.files import TooManyRows, workbook
from config.language import tr
from dashboards import export
from dashboards import fleet as fleet_module
from inventory.models import Server, Tag
from lifecycle.models import ProductMatch
from nvd.models import Vulnerability
from scores.models import Epss
from vulns.rules import Summary

from .test_api_search import mark
from .test_dashboards import add, dates, fleet, install, packages  # noqa: F401
from .test_eol_server import product
from .test_language import choose

pytestmark = pytest.mark.django_db
SPACE = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def sheets(content):
    """[[row, ...]] of each sheet: a text or a number for each cell."""
    book = zipfile.ZipFile(io.BytesIO(content))
    found = []
    for name in sorted(name for name in book.namelist() if "worksheets/sheet" in name):
        rows = []
        for row in ElementTree.fromstring(book.read(name)).iter(f"{SPACE}row"):
            cells = []
            for cell in row:
                if cell.get("t") == "inlineStr":
                    cells.append("".join(part.text or "" for part in cell.iter(f"{SPACE}t")))
                else:
                    assert cell.get("t") in (None, "n") and cell.find(f"{SPACE}f") is None
                    cells.append(float(cell.find(f"{SPACE}v").text))
            rows.append(cells)
        found.append(rows)
    return found


@pytest.fixture
def ask(admin_client):
    def do(table, query="", name="csv", client=admin_client):
        response = client.post(f"/dashboards/export/{table}/?{query}", {"format": name})
        assert response.status_code == 200, response.get("Location")
        content = b"".join(response.streaming_content)
        if name == "xlsx":
            rows, about = sheets(content)
            return about, rows[0], rows[1:]
        lines = list(csv.reader(io.StringIO(content.decode("utf-8-sig"), newline="")))
        cut = lines.index([])
        return lines[:cut], lines[cut + 1], lines[cut + 2 :]

    return do


def as_dicts(answer):
    _, columns, rows = answer
    assert all(len(row) == len(columns) for row in rows)
    return [dict(zip(columns, row, strict=True)) for row in rows]


def read_pins(server):
    now = timezone.now()
    PinReading.objects.create(server=server, state="read", checked_at=now, read_at=now)


@pytest.fixture
def everything(fleet, packages):  # noqa: F811
    """At least one row in each list. The key of a server is needed by two of them."""
    server = Server.objects.get(name="ended")
    server.installations.filter(component__name="other").update(ended_at=timezone.now())
    read_pins(server)
    Pin.objects.create(server=server, package="tool", pin="version 1.*", priority=1001, file="/a")
    return server


def query_of(table, server):
    return f"server={server.pk}" if export.TABLES[table].needs_server else ""


# The content


@pytest.mark.parametrize("table", export.TABLES)
def test_both_formats_have_the_same_rows(everything, ask, table):
    query = query_of(table, everything)
    _, columns, rows = ask(table, query)
    _, others, cells = ask(table, query, "xlsx")
    assert rows and columns == others and len(set(columns)) == len(columns)
    as_text = [[f"{c:g}" if isinstance(c, float) else c for c in row] for row in cells]
    clean = [[re.sub(r"(^|(?<=[;\s]))'(?=[-=+@])", "", cell) for cell in row] for row in rows]
    assert as_text == clean
    assert all(cell.strip() for row in rows for cell in row), "an empty cell says nothing"


@pytest.mark.parametrize("table", export.TABLES)
def test_the_whole_list_of_the_page(everything, add, admin_client, ask, table):  # noqa: F811
    """More than a page, and the same total as the page."""
    for number in range(60):
        server = add(f"more-{number}", {"tool": f"1.{number}"})
        Pin.objects.create(server=server, package="tool", pin="version 2", priority=1, file="/a")
        read_pins(server)
        install(everything, f"part-{number}", "1.0")
    Installation.objects.update(first_seen=timezone.now())
    query = query_of(table, everything)
    page = admin_client.get(f"/{ADDRESS[table]}/?{query}")
    shown = page.context["page"].paginator.count if "page" in page.context else None
    rows = ask(table, query)[2]
    assert len(rows) == len({tuple(row) for row in rows})
    if table == "server":  # not cut into pages
        assert len(rows) > 50
    else:
        assert shown == len(rows)
        assert len(rows) > 50 or table in ("cves", "calendar")


ADDRESS = {
    "software": "software",
    "places": "dashboards/places",
    "end-of-life": "dashboards/eol",
    "calendar": "calendar",
    "cves": "cves",
    "servers": "servers",
    "server": "dashboards/server",
    "pins": "dashboards/pins",
    "history": "dashboards/history",
    "changes": "changes",
}


def test_every_page_has_its_buttons(everything, admin_client):
    assert set(ADDRESS) == set(export.TABLES)
    for table, address in ADDRESS.items():
        query = f"{query_of(table, everything)}&q=o"
        page = admin_client.get(f"/{address}/?{query}").content.decode()
        assert f'action="/dashboards/export/{table}/?' in page, table


def test_the_filters_are_the_ones_of_the_page(fleet, ask):  # noqa: F811
    rows = as_dicts(ask("software", "q=tool&state=ended"))
    assert [(row["Component"], row["Version"]) for row in rows] == [("tool", "1.5")]
    about = ask("software", "q=tool&state=ended")[0]
    assert any("tool" in row[1] for row in about if row[0] == "Chosen filter")
    assert sum(row[0] == "Chosen filter" for row in about) == 2
    assert ["Chosen filter", "None"] in ask("software")[0]


def chosen(about):
    return [row[1] for row in about if row[0] == "Chosen filter"]


def test_a_filter_that_nobody_chose_is_written(everything, ask):
    assert chosen(ask("calendar")[0]) == ["Period: 6 months", "Already at end of life: Hidden"]
    assert "Already at end of life: Displayed" in chosen(ask("calendar", "ended=yes")[0])
    assert chosen(ask("changes")[0]) == ["Period: 24 hours"]
    assert chosen(ask("places")[0]) == ["Status: Installed"]
    # The period of the history is only the one of its timeline.
    found = chosen(ask("history", f"server={everything.pk}&days=30")[0])
    assert found == [f"Server: {everything.name}"]


def test_what_the_calendar_leaves_out(fleet, ask):  # noqa: F811
    warnings = [row[1] for row in ask("calendar")[0] if row[0] == "Warning"]
    assert "Versions already at end of life, not in this list: 1." in warnings
    assert "Versions without a known date, not in this list: 2." in warnings
    warnings = [row[1] for row in ask("calendar", "ended=yes")[0] if row[0] == "Warning"]
    assert not any("already" in text for text in warnings)


def test_a_list_of_one_server_has_its_own_warnings(fleet, ask):  # noqa: F811
    server = Server.objects.get(name="ended")
    for table in ("server", "history"):
        warnings = [r[1] for r in ask(table, f"server={server.pk}")[0] if r[0] == "Warning"]
        assert not any("Servers never collected" in text for text in warnings)
    never = Server.objects.get(name="never")
    warnings = [r[1] for r in ask("server", f"server={never.pk}")[0] if r[0] == "Warning"]
    assert "Never collected: nothing is known about this server." in warnings
    warnings = [r[1] for r in ask("pins", f"server={never.pk}")[0] if r[0] == "Warning"]
    assert warnings == ["The pins of this server were never read"]


def test_the_audit_log_stays_in_english(fleet, admin_client, ask):  # noqa: F811
    choose(admin_client, "fr")
    ask("software", "state=ended")
    details = AuditEntry.objects.get(action="list exported").details
    assert details["filters"] == "End of life: End of life"


# What is not known


def test_not_checked_is_never_zero(packages, ask):  # noqa: F811
    rows = {row["Server"]: row for row in as_dicts(ask("places"))}
    known, unknown = rows["web-1"], rows["web-3"]
    assert (known["Open CVEs"], known["Are the CVEs complete?"]) == ("2", "Yes")
    assert (unknown["Open CVEs"], unknown["Are the CVEs complete?"]) == ("Not checked", "No")
    assert unknown["Known to be exploited"] == "Not checked"
    assert unknown["Why the CVEs are not complete"] not in ("", "—")


def test_the_known_cves_are_in_the_list_of_the_software(packages, admin_client, ask):  # noqa: F811
    """A version checked everywhere, or on some of its servers only, keeps its numbers."""
    versions = admin_client.get("/software/").context["page"].object_list
    rows = {(row["Component"], row["Version"]): row for row in as_dicts(ask("software"))}
    found = []
    for item in versions:
        row = rows[item.component.name, item.version]
        assert row["Are the CVEs complete?"] == ("No" if item.reasons or item.only_fixed else "Yes")
        if item.found:
            assert row["Open CVEs"] == str(len(item.found))
            assert "0" not in list(row.values())[5:12] or not item.reasons
            found.append(bool(item.reasons))
    assert found
    Server.objects.exclude(name="web-1").delete()  # nothing left without an answer
    rows = [row for row in as_dicts(ask("software")) if row["Open CVEs"] == "2"]
    assert [row["Are the CVEs complete?"] for row in rows] == ["Yes"]


def test_marked_and_unimportant_cves_are_counted(packages, admin, ask):  # noqa: F811
    server = Server.objects.get(name="web-1")
    [before] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert (before["Open CVEs"], before["Marked as not concerned"]) == ("2", "0")
    for cve in ("CVE-2026-0001", "CVE-2026-0002"):
        mark(server, before["Component"], cve)
    [row] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert (row["Open CVEs"], row["Marked as not concerned"]) == ("0", "2")
    assert row["Marked, and known to be exploited"] == "Unknown"  # without the NVD
    assert row["Unimportant CVEs"] == before["Unimportant CVEs"] == "1"
    about = ask("cves")[0]
    assert any("marked as not concerned" in line[1] for line in about if line[0] == "Warning")


def test_an_inactive_component_is_not_complete(packages, ask):  # noqa: F811
    Component.objects.update(is_active=False)
    for table in ("software", "places"):
        assert {row["Are the CVEs complete?"] for row in as_dicts(ask(table))} == {"No"}


def test_exploited_is_not_known_without_the_nvd(packages, ask):  # noqa: F811
    Vulnerability.objects.all().delete()
    assert {row["Known to be exploited"] for row in as_dicts(ask("cves"))} == {"Not known"}
    [row] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert row["Known to be exploited"] == "Unknown"
    for number in (1, 2, 3):
        cve = f"CVE-2026-000{number}"
        content = {"exploited": "2026-01-02"} if number == 1 else {}
        Vulnerability.objects.create(
            cve=cve, content=content, published_at=timezone.now(), modified_at=timezone.now()
        )
    rows = {row["CVE"]: row["Known to be exploited"] for row in as_dicts(ask("cves"))}
    assert rows == {"CVE-2026-0001": "Yes", "CVE-2026-0002": "No"}
    [row] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert row["Known to be exploited"] == "1"


def exploited_on_one(number):
    for cve in range(1, number + 1):
        Vulnerability.objects.create(
            cve=f"CVE-2026-000{cve}",
            content={"exploited": "2026-01-02"} if cve == 1 else {},
            published_at=timezone.now(),
            modified_at=timezone.now(),
        )


def test_a_minimum_is_not_a_total(packages, ask):  # noqa: F811
    """One is exploited, and nothing is known about the other one."""
    exploited_on_one(1)
    [row] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert row["Known to be exploited"] == "1 or more"


def test_the_urgent_ones_are_not_known_without_the_nvd(packages, ask):  # noqa: F811
    """An exploited CVE is always P1: 0 would hide it."""
    Epss.objects.all().delete()
    note = "Their priority can be too low: a CVE known to be exploited is always P1."
    for table in ("software", "places", "server"):
        query = query_of(table, Server.objects.get(name="web-1"))
        assert {row["P1 urgent"] for row in as_dicts(ask(table, query))} <= {
            "Unknown",
            "Not checked",
        }
    answer = ask("cves", "priority=1")
    assert answer[2] == [] and note in warnings_of(answer)
    exploited_on_one(1)
    [row] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert row["P1 urgent"] == "1 or more"
    Vulnerability.objects.all().delete()
    exploited_on_one(3)
    [row] = [row for row in as_dicts(ask("places")) if row["Server"] == "web-1"]
    assert row["P1 urgent"] == "1" and note not in warnings_of(ask("cves"))


def test_none_found_is_not_zero_with_a_doubt(packages, ask):  # noqa: F811
    packages.findings.all().delete()
    for table in ("software", "places", "server"):
        query = query_of(table, Server.objects.get(name="web-1"))
        Component.objects.update(is_active=True)
        Server.objects.filter(name="web-3").delete()
        [row] = [row for row in as_dicts(ask(table, query)) if row.get("Server") != "web-2"]
        assert (row["Open CVEs"], row["Are the CVEs complete?"]) == ("0", "Yes")
        Component.objects.update(is_active=False)
        [row] = [row for row in as_dicts(ask(table, query)) if row.get("Server") != "web-2"]
        assert (row["Open CVEs"], row["P1 urgent"], row["Marked as not concerned"]) == (
            *["Unknown"] * 3,
        )
        assert row["Known to be exploited"] == "Unknown"


def test_a_database_without_the_cves_that_have_no_fix(packages, ask, monkeypatch):  # noqa: F811
    Server.objects.exclude(name="web-3").delete()
    found = Summary(True, only_fixed=True, dated_at=timezone.now())
    monkeypatch.setattr(fleet_module.vulns, "summaries", lambda _, rows: [found for _ in rows])
    for table in ("software", "places"):
        [row] = as_dicts(ask(table))
        assert (row["Open CVEs"], row["Are the CVEs complete?"]) == ("Unknown", "No")
        assert "does not publish the CVEs without a fix" in row["Why the CVEs are not complete"]


def warnings_of(answer):
    return [row[1] for row in answer[0] if row[0] == "Warning"]


def test_what_is_removed_has_no_number(everything, ask):
    [row] = as_dicts(ask("places", "status=removed"))
    assert {row["Open CVEs"], row["Are the CVEs complete?"]} == {"Not counted: no longer installed"}


def test_the_pins_of_a_former_reading(everything, ask):
    query = f"server={everything.pk}"
    everything.installations.update(origin="package")
    for table in ("server", "pins"):
        assert not any("pins" in text for text in warnings_of(ask(table, query)))
    PinReading.objects.update(read_at=timezone.now() - timedelta(days=9))
    assert any("APT pins read on" in text for text in warnings_of(ask("server", query)))
    assert "Read more than 3 days ago: it may have changed" in warnings_of(ask("pins", query))
    assert any("Servers never read" in text for text in warnings_of(ask("pins")))
    [row] = as_dicts(ask("pins"))
    assert row["State of the reading"] == "Read more than 3 days ago: it may have changed"
    PinReading.objects.update(state="failed", reason="Refused.")
    assert any("pins failed" in text for text in warnings_of(ask("server", query)))
    assert {row["APT pin"] for row in as_dicts(ask("server", query))} == {"Unknown"}
    [row] = as_dicts(ask("pins"))
    assert row["State of the reading"] == "The last reading failed: it may have changed"
    assert "Refused." in warnings_of(ask("pins", query))


def test_the_age_of_each_data(fleet, ask, monkeypatch):  # noqa: F811
    now, old = timezone.now(), {"is_old": True}
    status = {
        "lifecycle": {"dated_at": now, "is_stale": True, "failure": object()},
        "nvd": {"covered_until": now} | old,
        "scores": {"file": SimpleNamespace(published_at=now), "is_cvss_partial": True} | old,
    }
    for name, given in status.items():
        fake = {**getattr(export, name).data_status(), **given}
        monkeypatch.setattr(getattr(export, name), "data_status", lambda fake=fake: fake)
    vulns = [row | old for row in export.vulns.data_status()]
    for row in vulns:
        row["source"].imported_at = row["source"].published_at = now
    monkeypatch.setattr(export.vulns, "data_status", lambda: vulns)
    ages = export._ages()
    late = [name for name, _, text in ages if "it may have changed since" in text]
    assert len(late) == 3 + len(vulns) and "NVD" in late
    assert ("NVD", "Not completely imported: some CVEs can be missing.", "") in ages
    assert ("End-of-life dates", "The last import failed.", "") in ages
    [nvd] = [text for name, _, text in ages if name == "NVD" and text]
    assert nvd.startswith("More than one day old")


def test_a_negative_number_is_not_a_formula(everything, ask):
    Pin.objects.update(priority=-1)
    [row] = as_dicts(ask("pins"))
    assert row["Priority"] == "-1"


def test_an_unknown_end_of_life(fleet, ask):  # noqa: F811
    [row] = [row for row in as_dicts(ask("end-of-life")) if row["Component"] == "other"]
    assert (row["State"], row["End of life"], row["Last published"]) == (
        "Unknown",
        "Not known",
        "Not known",
    )


def test_a_server_never_collected(fleet, ask):  # noqa: F811
    row = {row["Name"]: row for row in as_dicts(ask("servers"))}["never"]
    assert (row["State"], row["Last collection"]) == ("Unknown", "Never")
    assert row["Collected in the last 3 days"] == "No"
    assert row["Connection"] == "Not tested"
    assert row["Versions with an unknown state"] == row["Components not determined"] == "Unknown"


def test_warnings_and_age_of_the_data(fleet, ask):  # noqa: F811
    about = ask("software")[0]
    assert any(
        re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d", row[1]) for row in about if "UTC" in row[0]
    )
    assert ["Warning", "Some versions can be missing."] in about
    assert ["Warning", "Servers never collected, or not for more than 3 days: 3."] in about
    ages = {row[1]: row[2:] for row in about if row[0] == "Data"}
    assert {"End-of-life dates", "NVD", "EPSS"} <= set(ages)
    assert ages["NVD"] == ["Never imported"]
    assert about == ask("software", name="xlsx")[0]


def test_an_empty_list_is_not_silent(add, ask):  # noqa: F811
    add("never", {}, age=None)
    about, _, rows = ask("cves")
    assert rows == [] and sum(row[0] == "Warning" for row in about) >= 2


# Values


def test_a_text_is_never_calculated(add, ask):  # noqa: F811
    server = add("web-1", {})
    install(server, "tool", "=1+1")
    install(server, "tool", "https://example.com/")
    install(server, "tool", "1.10")
    texts = {row["Version"] for row in as_dicts(ask("places", name="xlsx"))}
    assert texts == {"=1+1", "https://example.com/", "1.10"}  # typed as texts: see `sheets`
    assert "'=1+1" in {row["Version"] for row in as_dicts(ask("places"))}


def test_values_of_the_cells():
    late = datetime(2026, 1, 2, 23, 30, tzinfo=UTC)
    given = [None, "", 0, 7, 9.8, True, False, late, late.date(), export.raw("Yes"), [], ["Yes"]]
    expected = ["Not known", "—", 0, 7, 9.8, "Yes", "No", "2026-01-02 23:30", "2026-01-02"]
    assert [export.value(cell) for cell in given] == [*expected, "Yes", "—", "Yes"]


def test_what_a_spreadsheet_cannot_hold(monkeypatch):
    file = io.BytesIO()
    long = "x" * (files.CELL + 1)
    assert workbook(file, "A/B: [c] " * 9, ["One"], [[long], ["y" * files.CELL]], "About", []) == 2
    rows, _ = sheets(file.getvalue())
    assert rows[1] == ["Too long for a cell: 32768 characters. The CSV file has it."]
    assert rows[2] == ["y" * files.CELL]
    monkeypatch.setattr(files, "ROWS", 3)
    assert workbook(io.BytesIO(), "T", ["One"], [["x"]] * 2, "About", []) == 2
    with pytest.raises(TooManyRows):
        workbook(io.BytesIO(), "T", ["One"], [["x"]] * 3, "About", [])


def test_characters_that_xml_refuses():
    file = io.BytesIO()
    workbook(file, "T", ["One"], [["a\x00b\x1f\ufffe <&>"]], "About", [])
    assert "<&>" in sheets(file.getvalue())[0][1][0]


def test_in_the_language_of_the_person(fleet, admin_client, ask):  # noqa: F811
    choose(admin_client, "fr")
    about, columns, rows = ask("software")
    assert "Composant" in columns and ["Filtre choisi", "Aucun"] in about
    assert any("Inconnu" in cell for row in rows for cell in row)


@pytest.mark.parametrize("language", ["en", "fr", "es"])
def test_no_two_columns_have_the_same_name(language):
    with translation.override(language):
        for table in export.TABLES.values():
            names = [tr(name) for name in table.columns]
            assert len(set(names)) == len(names), names


# Refusals


@pytest.mark.parametrize(
    ("table", "query"),
    [
        ("software", "state=wrong"),
        ("software", "other=1"),
        ("cves", "component=999999"),
        ("servers", "tag=999999"),
        ("server", ""),
        ("history", "server=999999"),
    ],
)
def test_never_a_list_without_its_filter(fleet, admin_client, table, query):  # noqa: F811
    response = admin_client.post(f"/dashboards/export/{table}/?{query}", {"format": "csv"})
    assert response.status_code == 302
    assert not AuditEntry.objects.filter(action="list exported").exists()


def test_the_name_of_an_unknown_filter(fleet, admin_client):  # noqa: F811
    url = "/dashboards/export/calendar/?utm=1"
    page = admin_client.post(url, {"format": "csv"}, follow=True).content.decode()
    assert "this page has no filter named utm" in page


@pytest.mark.django_db(transaction=True)
def test_one_export_at_a_time(admin, admin_client):
    ready, end = Event(), Event()

    def hold():
        try:
            with transaction.atomic():
                export.only_one(admin)
                ready.set()
                end.wait(10)
        finally:
            connection.close()

    url = "/dashboards/export/software/"
    with ThreadPoolExecutor(1) as pool:
        other = pool.submit(hold)
        assert ready.wait(10)
        page = admin_client.post(url, {"format": "csv"}, follow=True).content.decode()
        end.set()
        other.result()
    assert "still being written" in page
    assert admin_client.post(url, {"format": "csv"}).status_code == 200


def test_a_list_that_is_too_long(fleet, admin_client, monkeypatch):  # noqa: F811
    monkeypatch.setattr(files, "ROWS", 2)
    url = "/dashboards/export/software/"
    response = admin_client.post(url, {"format": "xlsx"}, follow=True)
    assert "too long for a spreadsheet" in response.content.decode()
    assert admin_client.post(url, {"format": "csv"}).status_code == 200


def test_an_error_gives_no_file(fleet, admin_client, monkeypatch):  # noqa: F811
    def broken(row):
        raise RuntimeError("in the middle")

    monkeypatch.setattr(export, "_state", broken)
    with pytest.raises(RuntimeError):
        admin_client.post("/dashboards/export/software/", {"format": "csv"})
    assert not AuditEntry.objects.filter(action="list exported").exists()


def test_wrong_addresses(fleet, admin_client):  # noqa: F811
    assert admin_client.get("/dashboards/export/software/").status_code == 405
    assert admin_client.post("/dashboards/export/other/", {"format": "csv"}).status_code == 404
    for name in ("pdf", ""):
        response = admin_client.post("/dashboards/export/software/", {"format": name}, follow=True)
        assert "choose a format" in response.content.decode()


def test_the_file_and_the_audit_log(fleet, admin_client):  # noqa: F811
    AuditEntry.objects.all().delete()
    url = "/dashboards/export/software/?q=tool"
    response = admin_client.post(url, {"format": "xlsx"})
    assert response["Content-Type"] == XLSX and "no-store" in response["Cache-Control"]
    assert re.search(
        r'attachment; filename="software_[\d_-]+\.xlsx"', response["Content-Disposition"]
    )
    entry = AuditEntry.objects.get()
    assert (entry.action, entry.object_type, entry.object_name) == (
        "list exported",
        "file",
        "Software",
    )
    assert entry.details["format"] == "xlsx" and "tool" in entry.details["filters"]
    assert entry.details["rows"] == 4


# Rights


@pytest.mark.tag_rights
def test_only_the_visible_servers(packages, add, client, make_user, ask):  # noqa: F811
    tag = Tag.objects.create(name="Mine")
    seen, hidden = Server.objects.get(name="web-1"), add("hush", {"ghost": "9.9.9"})
    seen.tags.add(tag)
    for server in (seen, hidden):
        read_pins(server)
        Pin.objects.create(server=server, package=server.name, pin="version 1", file="/a")
    user = make_user("visitor", Role.VIEWER)
    user.tags.set([tag])
    client.force_login(user)
    for table in export.TABLES:
        for name in ("csv", "xlsx"):
            answer = ask(table, query_of(table, seen), name, client)
            text = str(answer)
            assert "hush" not in text and "ghost" not in text and "web-2" not in text, table
            assert ["Servers", "Only those that your account can see."] in answer[0]
    for table in ("server", "history"):
        url = f"/dashboards/export/{table}/?server={hidden.pk}"
        assert client.post(url, {"format": "csv"}).status_code == 302
    url = f"/dashboards/export/cves/?component={Component.objects.get(name='ghost').pk}"
    assert client.post(url, {"format": "csv"}).status_code == 302


def test_number_of_queries(add, ask, django_assert_max_num_queries):  # noqa: F811
    for number in range(40):
        add(f"web-{number}", {"tool": f"1.{number}"})
    for table in ("software", "places", "servers", "cves", "end-of-life", "changes"):
        with django_assert_max_num_queries(70):
            ask(table)


def test_each_version_is_in_the_calendar_or_in_its_warnings(add, ask):  # noqa: F811
    """A date of today, and an end without a date, were in neither."""
    today = timezone.now().date()
    days = [("1.1", 0), ("1.2", -9), ("1.3", 9), ("1.4", 900)]
    cycles = [(name, today + timedelta(days=number)) for name, number in days]
    dated, old = product("dated", "Dated", *cycles), product("old", "Old", ("1", None))
    old.cycles.update(is_eol=True)
    for chosen in (dated, old):
        component = Component.objects.create(name=chosen.name)
        ProductMatch.objects.create(component=component, product=chosen)
    add("web-1", {"dated": "1.1", "old": "1.0", "nobody": "1.0"})
    for number, version in enumerate(["1.2", "1.3", "1.4"], start=2):
        add(f"web-{number}", {"dated": version})

    about, _, rows = ask("calendar")
    assert [row[5] for row in rows] == ["1.3"]
    assert [row[1] for row in about if row[0] == "Warning" and "not in this list" in row[1]] == [
        "Versions already at end of life, not in this list: 3.",
        "Versions with a later date, not in this list: 1.",
        "Versions without a known date, not in this list: 1.",
    ]
    about, _, rows = ask("calendar", "ended=yes")
    assert sorted(row[5] for row in rows) == ["1.1", "1.2", "1.3"]
    assert [row[1] for row in about if row[0] == "Warning" and "not in this list" in row[1]] == [
        "Versions already at end of life, not in this list: 1.",
        "Versions with a later date, not in this list: 1.",
        "Versions without a known date, not in this list: 1.",
    ]


def test_history_without_a_successful_collection_says_the_last_date(add, ask, admin_client):  # noqa: F811
    """The jobs can be lost: today would say that somebody looked at the server."""
    server = add("web-1", {"tool": "1.0"}, age=None)
    seen = timezone.now() - timedelta(days=40)
    Installation.objects.update(first_seen=seen - timedelta(days=9), last_seen=seen)
    row = as_dicts(ask("history", f"server={server.pk}"))[0]
    assert f"Still installed on {seen:%Y-%m-%d}" in row.values()
    page = admin_client.get(f"/dashboards/history/?server={server.pk}").content.decode()
    assert f"still installed on {seen:%Y-%m-%d}" in page
    assert f"still installed on {timezone.now():%Y-%m-%d}" not in page
