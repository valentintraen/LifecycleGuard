"""The dashboards: end of life, one server, pins, places, history, charts of the home page."""

import os
import re
import subprocess
from datetime import timedelta

import pytest
from django.utils import timezone

from catalog import pins as pins_module
from catalog.commands import limited
from catalog.services import Probe
from collect.models import Pin, PinReading
from dashboards import services
from dashboards.fleet import Fleet
from inventory.models import ConnectionStatus, Server, Tag
from inventory.ssh import ConnectionFailed
from jobs.models import Job
from lifecycle.models import Cycle, ManualDate, Product, ProductMatch

from .test_catalog import system
from .test_collect import dpkg, run  # noqa: F401
from .test_dashboards import add, dates, fleet, install, packages  # noqa: F401

READ = limited(pins_module.COMMAND)
FILE = "\x1e/etc/apt/preferences.d/tool.pref\n"


def rows_of(page):
    """[text of each line] of the last table of a page."""
    body = page.split("<tbody")[-1]
    lines = re.findall(r"<tr.*?</tr>", body, re.S)
    return [re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", line)).strip() for line in lines]


def get(client, url):
    response = client.get(url)
    assert response.status_code == 200
    return response.content.decode()


# End of life by software


def test_every_version_is_in_the_list(fleet, admin_client):  # noqa: F811
    page = get(admin_client, "/dashboards/eol/")
    rows = rows_of(page)
    assert len(rows) == 5 and "End of life 1" in re.sub(r"<[^>]*>|\s+", " ", page).replace(
        "  ", " "
    )
    for key, number in (("ended", 1), ("ending", 1), ("unknown", 2), ("supported", 1)):
        assert len(rows_of(get(admin_client, f"/dashboards/eol/?state={key}"))) == number, key
    assert "Servers never collected, or not for more than 3 days: 3" in page
    page = get(admin_client, "/dashboards/eol/?version=77")
    assert "Nothing that was found matches, but some versions can be missing." in page


def test_last_version_of_the_cycle(add, dates, admin_client):  # noqa: F811
    Cycle.objects.filter(name="3").update(latest="3.2")
    add("old", {"tool": "3.1"})
    add("last", {"tool": "3.2"})
    system = add("system", {})
    install(system, "tool", "3.1.9", origin="package", provider="distribution")
    found = {
        row.split()[1]: re.search(r"(Yes|No|Not compared|Unknown) (?!product)", row[20:])[1]
        for row in rows_of(get(admin_client, "/dashboards/eol/"))
        if "3.1.9" not in row
    }
    assert found == {"3.1": "No", "3.2": "Yes"}
    [row] = [row for row in rows_of(get(admin_client, "/dashboards/eol/")) if "3.1.9" in row]
    assert "Not compared" in row  # the distribution corrects its own version


# One server


def test_software_of_a_server(packages, admin_client):  # noqa: F811
    server = Server.objects.get(name="web-1")
    assert "Choose a server" in get(admin_client, "/dashboards/server/")
    page = get(admin_client, f"/dashboards/server/?server={server.pk}")
    [row] = rows_of(page)
    assert "tool" in row and "P1 urgent: 1" in row
    # Never read: its pins are not known, which is not "no pin".
    assert "No pin" not in row and row.count("Unknown") >= 1
    PinReading.objects.create(
        server=server, state="read", checked_at=timezone.now(), read_at=timezone.now()
    )
    assert "No pin" in rows_of(get(admin_client, f"/dashboards/server/?server={server.pk}"))[0]
    Pin.objects.create(server=server, package="tool", pin="version 1.0-1", file="x")
    Pin.objects.create(server=server, package="to*", pin="version 2", file="x")
    [row] = rows_of(get(admin_client, f"/dashboards/server/?server={server.pk}"))
    assert "Followed version 1.0-1" in row and "Not followed version 2" in row


def test_an_unchecked_server_is_never_without_cve(packages, admin_client):  # noqa: F811
    for name in ("web-3",):
        page = get(admin_client, f"/dashboards/server/?server={Server.objects.get(name=name).pk}")
        assert "No open CVE" not in page and "not everything could be checked" in page
    empty = Server.objects.create(name="never", address="192.0.2.8")
    page = get(admin_client, f"/dashboards/server/?server={empty.pk}")
    assert "No open CVE" not in page and "nothing is known about this server" in page


def test_an_unknown_server_is_refused(admin_client):
    for name in ("server", "history", "pins"):
        assert "Select a valid choice" in get(admin_client, f"/dashboards/{name}/?server=999")


# Where software is installed


def test_places(fleet, admin_client):  # noqa: F811
    server, now = Server.objects.get(name="ended"), timezone.now()
    install(server, "tool", "2.9", first_seen=now - timedelta(hours=3))
    install(server, "tool", "1.4", ended_at=now - timedelta(hours=30))
    for query, versions in (
        ("since=2h", []),
        ("since=6h", ["2.9"]),
        ("version=2", ["2.9", "2.0", "2.0"]),
        ("status=removed", ["1.4"]),
        ("status=removed&since=24h", []),
        ("status=removed&since=7d", ["1.4"]),
    ):
        response = admin_client.get(f"/dashboards/places/?{query}")
        assert [item["row"].version for item in response.context["rows"]] == versions, query
    page = get(admin_client, "/dashboards/places/?status=removed")
    assert "Not counted: no longer installed" in page and "No open CVE" not in page
    tag = Tag.objects.create(name="Web")
    tag.servers.add(server)
    assert len(rows_of(get(admin_client, f"/dashboards/places/?tag={tag.pk}"))) == 3
    page = get(admin_client, "/dashboards/places/")
    assert "Not collected for more than 3 days: it may have changed" in page


def test_same_answers_as_the_page_of_the_software(packages, admin_client):  # noqa: F811
    [web_3] = [
        row for row in rows_of(get(admin_client, "/dashboards/places/")) if row.startswith("web-3")
    ]
    assert "Not checked" in web_3 and "No open CVE" not in web_3


# History


def test_history(add, dates, admin_client):  # noqa: F811
    server, now = add("web-1", {"tool": "3.1"}), timezone.now()
    install(server, "tool", "1.2", ended_at=now - timedelta(days=40))
    install(server, "tool", "1.1", ended_at=now - timedelta(days=200))
    page = get(admin_client, f"/dashboards/history/?server={server.pk}")
    assert len(rows_of(page)) == 3 and page.count("Still installed</span>") == 1
    lines = admin_client.get(f"/dashboards/history/?server={server.pk}").context["lines"]
    assert [[span.text for span in line["spans"]] for line in lines] == [["1.2", "3.1"]]
    assert {span.tone for span in lines[0]["spans"]} == {"ended", "supported"}
    page = get(admin_client, f"/dashboards/history/?server={server.pk}&q=missing")
    assert "No component matches" in page


# Home


def test_charts_of_the_home_page(packages, fleet, admin_client):  # noqa: F811
    page = admin_client.get("/").context
    assert page["servers_by_state"]["total"] == page["servers"] == Server.objects.count()
    assert page["versions_by_state"]["total"] == page["versions"]
    assert page["by_priority"]["total"] == page["by_severity"]["total"] == 2
    assert page["first_seen"]["total"] == 2 and page["coming"]["total"] == 1
    [software] = page["software_ranking"]
    assert (software["label"], software["total"]) == ("tool", 2)
    assert [row["label"] for row in page["server_ranking"]] == ["web-1", "web-2"]
    first = page["worst"][0]
    assert first["server"].name == "ended" and not first["cves"].is_known


# Reading the pins


@pytest.fixture
def pinned(run):  # noqa: F811
    """Collect again with this output of the files. Return the reading."""

    def do(output, status=0, replies=None):
        run({**(replies or dpkg()), READ: (status, output.encode())})
        return PinReading.objects.get()

    return do


def test_pins_are_collected_and_a_failure_keeps_them(pinned, admin_client):
    text = FILE + "Package: tool\nPin: version 1.*\nPin-Priority: 1001\n"
    reading = pinned(text)
    assert (reading.state, reading.reason) == ("read", "") and Pin.objects.count() == 1
    for output, status in (("", 1), ("anything", 0), (FILE + "<p>", 0)):
        failed = pinned(output, status)
        assert failed.state == "failed" and failed.reason and failed.read_at == reading.read_at
        assert Pin.objects.count() == 1
        page = get(admin_client, "/dashboards/pins/")
        assert "Some pins can be missing" in page and "the last reading failed" in page
    assert Job.objects.first().status == "done"  # the other results are kept
    assert pinned("").state == "read" and Pin.objects.count() == 0
    assert "No pin matches" in get(admin_client, "/dashboards/pins/")


def test_a_system_without_apt(pinned, admin_client):
    reading = pinned("", replies=system("rocky", "rpm", b""))
    assert reading.state == "absent" and "does not use APT" in get(
        admin_client, f"/dashboards/pins/?server={reading.server_id}"
    )


def test_an_unknown_system_may_have_apt(pinned, admin_client):
    for release in ((0, b"ID=mydistro\n"), (1, b"")):
        reading = pinned("", replies={"cat /etc/os-release": release})
        assert reading.state == "failed" and "may use APT" in reading.reason
        server = f"?server={reading.server_id}"
        assert "does not use APT" not in get(admin_client, f"/dashboards/pins/{server}")


def test_a_connection_that_ends_keeps_the_versions():
    class Session:
        def run(self, *args, **fields):
            raise ConnectionFailed(ConnectionStatus.TIMEOUT)

    probe = Probe(Session())
    probe._os_release = {"ID": "debian"}
    assert probe.pins() == (None, "The connection ended before they were read.")


def test_pins_never_read_are_not_an_answer(add, admin_client):  # noqa: F811
    add("web-1", {})
    page = get(admin_client, "/dashboards/pins/")
    assert "Servers whose pins were never read: 1" in page
    assert "No pin matches among those that are known" in page


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_the_real_command(tmp_path):
    def execute():
        command = pins_module.COMMAND.replace("/etc/apt", str(tmp_path))
        done = subprocess.run(["sh", "-c", command], capture_output=True, timeout=30)
        return done.returncode, done.stdout.decode().replace(str(tmp_path), "/etc/apt")

    assert execute() == (0, "")  # no file at all: no pin
    tmp_path.chmod(0)
    assert execute()[0] == 1
    tmp_path.chmod(0o700)
    (tmp_path / "preferences").write_text("Package: a\nPin: version 1")
    folder = tmp_path / "preferences.d"
    folder.mkdir()
    assert len(pins_module.parse(execute()[1])) == 1
    (folder / "with space.pref").write_text("ignored by APT")
    (folder / "b.pref").write_text("Package: b\nPin: version 1\n")
    status, text = execute()
    assert status == 0 and [pin.package for pin in pins_module.parse(text)] == ["a", "b"]
    (folder / "b.pref").chmod(0)
    assert execute()[0] == 1
    (folder / "b.pref").chmod(0o600)
    folder.chmod(0)
    assert execute()[0] == 1  # a folder that cannot be read is not an empty one
    folder.chmod(0o100)
    assert execute()[0] == 1
    folder.chmod(0o400)
    assert execute()[0] == 1  # its files are named, but cannot be opened
    folder.chmod(0o700)


# What is not known


@pytest.fixture
def clean(packages):  # noqa: F811
    """web-1: one version, compared, without any CVE."""
    packages.findings.all().delete()
    return Server.objects.get(name="web-1")


def panel(client, server):
    page = get(client, f"/dashboards/server/?server={server.pk}")
    return page.split("Open CVEs by priority</h2>")[1].split("</section>")[0]


def test_no_cve_is_said_only_when_it_is_true(clean, admin_client):
    assert "No open CVE found" in panel(admin_client, clean)
    job = Job.objects.filter(server=clean)
    for values in (
        {"unknown": [{"component": "other", "reason": "Refused."}]},
        {"started_at": timezone.now() - timedelta(days=9)},
    ):
        before = job.values(*values).get()
        job.update(**values)
        text = panel(admin_client, clean)
        assert "No open CVE found" not in text and "not everything could be checked" in text
        [row] = [i for i in admin_client.get("/").context["worst"] if i["server"] == clean]
        assert not row["cves"].is_known
        job.update(**before)


def test_marked_and_unimportant_cves_are_told(packages, admin_client, monkeypatch):  # noqa: F811
    packages.findings.exclude(is_minor=True).delete()
    text = panel(admin_client, Server.objects.get(name="web-1"))
    assert "No other CVE found" in text and "1 unimportant" in text
    assert "No open CVE found" not in text


def test_nothing_known_is_not_zero(admin_client):
    page = get(admin_client, "/")
    assert "0 urgent CVEs" not in page and "not everything was checked" in page
    assert "none known to be exploited" not in page


def test_old_pins_are_told(clean, admin_client):
    old = timezone.now() - timedelta(days=4)
    PinReading.objects.create(server=clean, state="read", checked_at=old, read_at=old)
    Pin.objects.create(server=clean, package="tool", pin="version 1.0-1", file="x")
    page = get(admin_client, "/dashboards/pins/")
    assert "read more than 3 days ago: 1" in page and "it may have changed" in page
    page = get(admin_client, f"/dashboards/pins/?server={clean.pk}")
    assert "they may have changed" in page


def test_a_pin_with_an_expression_is_not_no_pin(clean, admin_client):
    now = timezone.now()
    PinReading.objects.create(server=clean, state="read", checked_at=now, read_at=now)
    Pin.objects.create(server=clean, package="/^to/", pin="version 9", file="x")
    [row] = rows_of(get(admin_client, f"/dashboards/server/?server={clean.pk}"))
    assert "Not compared" in row and "No pin" not in row


def test_an_uncertain_package_is_not_judged(add, dates, admin_client):  # noqa: F811
    """The distribution may have corrected it without changing its version."""
    Cycle.objects.filter(name="3").update(latest="3.2")
    install(add("web-1", {}), "tool", "3.1", origin="package", provider="")
    [row] = rows_of(get(admin_client, "/dashboards/places/"))
    assert " No " not in row and "Unknown" in row
    page = get(admin_client, "/dashboards/eol/")
    assert '">No</span>' not in page


def test_places_tell_the_servers_that_could_not_be_read(fleet, admin_client):  # noqa: F811
    server = Server.objects.get(name="supported")
    Job.objects.filter(server=server).update(unknown=[{"component": "other", "reason": "No."}])
    text, one = "could not determine some components: 1", "could not determine this component: 1"
    other = server.installations.model.objects.filter(component__name="other").first()
    assert text in get(admin_client, "/dashboards/places/")
    assert one in get(admin_client, f"/dashboards/places/?component={other.component_id}")
    tool = server.installations.first().component_id
    assert one not in get(admin_client, f"/dashboards/places/?component={tool}")


def test_cycles_where_to_go(add, dates, admin_client):  # noqa: F811
    component = add("web-1", {"tool": "2.5"}).installations.get().component
    for url in (f"/software/{component.pk}/", f"/dashboards/eol/?component={component.pk}"):
        cycles = admin_client.get(url).context["cycles"]
        assert [(row["name"], row["versions"]) for row in cycles] == [("2", ["2.5"]), ("3", [])]
    assert "Cycles of the product" not in get(admin_client, "/dashboards/eol/")


def test_pins_in_failure_are_not_no_pin(clean, admin_client):
    PinReading.objects.create(server=clean, state="failed", checked_at=timezone.now(), reason="x")
    [row] = rows_of(get(admin_client, f"/dashboards/server/?server={clean.pk}"))
    assert "No pin" not in row and "No APT" not in row
    install(clean, "image", "1.0")
    rows = rows_of(get(admin_client, f"/dashboards/server/?server={clean.pk}"))
    assert "Not a package" in rows[0] and "Not a package" not in rows[1]


def test_an_expression_is_told_in_the_list_of_the_pins(clean, admin_client):
    Pin.objects.create(server=clean, package="/^zz/", pin="version 9", file="x")
    Pin.objects.create(server=clean, package="zz", pin="version 9", file="x")
    rows = rows_of(get(admin_client, "/dashboards/pins/"))
    assert "Regular expression: not compared" in rows[0]
    assert "No component of this server" in rows[1]


def test_old_data_never_says_yes(add, dates, admin_client):  # noqa: F811
    Cycle.objects.filter(name="3").update(latest="3.2")
    add("web-1", {"tool": "3.2"})
    assert '">Yes</span>' in get(admin_client, "/dashboards/eol/")
    Product.objects.update(published_at=timezone.now() - timedelta(days=31))
    assert '">Yes</span>' not in get(admin_client, "/dashboards/eol/")


def test_borrowed_dates_are_not_compared(add, dates, admin_client):  # noqa: F811
    """Another software that has the dates of this product, with its own versions."""
    Cycle.objects.filter(name="3").update(latest="3.2")
    component = add("web-1", {"backup-of-it": "3.1"}).installations.get().component
    ProductMatch.objects.create(component=component, product=Product.objects.get(name="tool"))
    [row] = rows_of(get(admin_client, "/dashboards/places/"))
    assert "Not compared" in row and "another product" in row


def test_history_of_a_server_that_nobody_collects(add, dates, admin_client):  # noqa: F811
    server = add("web-1", {"tool": "3.1"}, age=timedelta(days=30), is_suspended=True)
    Job.objects.update(unknown=[{"component": "other", "reason": "No."}])
    url = f"/dashboards/history/?server={server.pk}"
    page = get(admin_client, url)
    assert "Not collected for more than 3 days" in page and "Not determined by" in page
    [line] = admin_client.get(url).context["lines"]
    assert line["spans"][0].end == (timezone.now() - timedelta(days=30)).date()
    assert not services.server_cves(Fleet())[server.pk].is_known


def test_a_date_that_means_never(add, admin_client):  # noqa: F811
    component = add("web-1", {"tool": "1.0"}).installations.get().component
    values = {"eol_date": "9999-12-31", "author": "bob", "entered_at": timezone.now()}
    ManualDate.objects.create(component=component, version="1", **values)
    page = get(admin_client, "/calendar/?months=0&ended=yes")
    assert "1 version with a later one" in page


def test_the_legend_opens_the_same_number(packages, admin_client):  # noqa: F811
    for query in ("?priority=1", "?severity=unknown", "?priority=none&page=1"):
        context = admin_client.get(f"/cves/{query}").context
        for chart in (context["by_priority"], context["by_severity"]):
            for part in chart["parts"]:
                if part.value:
                    other = admin_client.get(f"/cves/{part.url}").context["page"]
                    assert other.paginator.count == part.value, (query, part)


def test_a_long_list_of_servers_is_cut(add, dates, admin_client):  # noqa: F811
    for number in range(25):
        add(f"web-{number:02}", {"tool": "3.1"})
    page = get(admin_client, "/dashboards/eol/")
    assert "25 servers" in page and "web-19" in page and "web-20" not in page
    assert "See all of them" in page
