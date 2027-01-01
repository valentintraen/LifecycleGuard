"""CVEs of a kernel without a known package: counted apart everywhere, and never left out."""

# ruff: noqa: F811

import csv
import io
from dataclasses import replace
from datetime import timedelta

import pytest
from django.utils import timezone

from api.models import Token
from collect.models import Installation
from dashboards import services as dashboards
from dashboards.fleet import Fleet
from exemptions import services
from exemptions.rules import is_apart, is_unlinked_kernel
from inventory.models import Tag
from jobs.models import Job
from matching.models import Result
from notify import events, watch
from notify.models import Delivery
from scores.models import Epss, EpssFile
from scores.rules import Priority

from .nvd_files import cve
from .test_dashboards import add  # noqa: F401
from .test_exemptions import mark  # noqa: F401
from .test_matching import (  # noqa: F401
    TOOL,
    author,
    cpe,
    data,
    decide,
    install,
    nvd,
    publish,
    show,
)
from .test_notifications import hook  # noqa: F401
from .test_nvd_import import clock, imported, site  # noqa: F401
from .test_speed import names_in

pytestmark = pytest.mark.django_db
UNAME = "uname -v; uname -r"
# Affected, according to its author, to review: with a low score.
LOW = {"CVE-2026-0010", "CVE-2026-0011", "CVE-2026-0012"}
EXPLOITED, URGENT, UNSCORED = "CVE-2026-0020", "CVE-2026-0021", "CVE-2026-0022"
KEPT = {EXPLOITED, URGENT, UNSCORED}


# Rules


@pytest.mark.parametrize(
    ("priority", "is_exploited", "expected"),
    [
        (Priority(2, 0.05), False, True),
        (Priority(3, 0.01), False, True),
        (Priority(4, 0.001), False, True),
        (Priority(1, 0.2), False, False),  # urgent
        (Priority(1, 0.001), True, False),
        (Priority(4, 0.001), True, False),
        (Priority(4, 0.001), None, False),  # perhaps exploited
        (Priority(None), False, False),  # perhaps serious
        (Priority(2, cvss=9.8), False, False),  # only EPSS tells that a CVE is P1
        (Priority(4, 0.001, is_unreadable=True), False, False),
        (Priority(None, 0.001, is_old=True), False, False),  # nothing recent says that it is low
        (Priority(2, 0.001, cvss=9.8, is_old=True), False, False),
        (Priority(3, 0.09, is_old=True), False, False),
    ],
)
def test_what_is_counted_apart(priority, is_exploited, expected):
    assert is_apart(priority, is_exploited) is expected


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"origin": "command", "name": UNAME}, True),
        ({"origin": "command", "name": UNAME, "source_package": "linux"}, False),  # linked
        ({"origin": "command", "name": "nginx -v"}, False),
        ({"origin": "package", "name": "uname"}, False),
    ],
)
def test_which_installation_is_an_unlinked_kernel(fields, expected):
    assert is_unlinked_kernel(Installation(**fields)) is expected


# Pages


def score(low=LOW):
    now = timezone.now()
    EpssFile.objects.update_or_create(
        pk=1, defaults={"model": "x", "published_at": now, "imported_at": now, "entries": 1}
    )
    for name in low:
        Epss.objects.update_or_create(cve=name, defaults={"score": 0.001, "percentile": 0.1})


@pytest.fixture
def make(data, install, decide, publish, monkeypatch):
    """make(server) is a kernel without a known package, compared with the NVD."""
    monkeypatch.setattr(services, "LINUX", ("example", ("", "tool")))
    affected = nvd(cpe(versionEndExcluding="1.4"))
    publish(
        cve(EXPLOITED, cisaExploitAdd="2026-12-01", **affected),
        cve(URGENT, **affected),
        cve(UNSCORED, **affected),
    )
    score()
    Epss.objects.create(cve=URGENT, score=0.9, percentile=0.99)

    def do(server="web-1", version="1.2.0", name=UNAME):
        row = install(version, name="linux_kernel", origin="command", server=server)
        Installation.objects.filter(pk=row.pk).update(name=name)
        row.refresh_from_db()
        now = timezone.now()
        job = {"type": "collect", "status": "done", "started_at": now, "finished_at": now}
        Job.objects.create(server=row.server, **job)
        decide(row, TOOL)
        return row

    return do


@pytest.fixture
def kernel(make):
    return make()


def test_each_cve_has_one_place(kernel):
    fleet = Fleet()
    [entry] = fleet.checked
    assert entry.found.keys() == KEPT and entry.apart.keys() == LOW == fleet.apart.keys()
    assert {row.cve for row in dashboards.cves(fleet)} == KEPT
    assert {row.cve for row in dashboards.cves(fleet, {"counted": "apart"})} == LOW
    assert fleet.apart_servers == {kernel.server_id}


def test_a_linked_kernel_changes_nothing(kernel):
    Installation.objects.update(source_package="kernel")
    [entry] = Fleet().checked
    assert entry.found.keys() == KEPT | LOW and not entry.apart


def test_another_system_that_uname_describes(kernel, monkeypatch):
    """Its author ports nothing: its CVEs are real ones."""
    monkeypatch.undo()
    [entry] = Fleet().checked
    assert entry.found.keys() == KEPT | LOW and not entry.apart


def test_without_epss_nothing_is_apart(kernel):
    """It was never imported, or the CVE is too recent for it."""
    Epss.objects.filter(cve="CVE-2026-0011").delete()
    assert Fleet().apart.keys() == LOW - {"CVE-2026-0011"}
    Epss.objects.all().delete()
    assert not Fleet().apart


def test_with_old_epss_scores_nothing_is_apart(kernel, admin_client):
    """After 30 days, a low score does not say any more that a CVE is low."""
    assert Fleet().apart.keys() == LOW
    EpssFile.objects.update(published_at=timezone.now() - timedelta(days=31))
    assert not Fleet().apart
    [entry] = Fleet().checked
    assert entry.found.keys() == KEPT | LOW
    page = admin_client.get("/cves/").content.decode()
    assert all(cve in page for cve in LOW)
    assert not any(cve in admin_client.get("/cves/?counted=apart").content.decode() for cve in LOW)


def test_one_that_is_open_elsewhere_is_only_counted_there(kernel, install):
    """The same CVE of another software is a real one: the numbers never count it twice."""
    other = install("1.2.0", name="other", server="web-1")
    Installation.objects.filter(pk=other.pk).update(component=kernel.component, name="image")
    fleet = Fleet()
    assert {row.cve for row in dashboards.cves(fleet)} == KEPT | LOW
    assert not fleet.apart and not dashboards.server_cves(fleet)[kernel.server_id].apart
    assert dashboards.cves(fleet, {"counted": "apart"}) == []


def test_every_page_gives_the_number(kernel, admin_client):
    server, component = kernel.server_id, kernel.component_id
    urls = {
        "/": "CVEs counted apart: 3",
        "/cves/": "CVEs counted apart: 3",
        "/cves/?q=2026-0011": "CVEs counted apart: 1",
        "/software/": "3 counted apart",
        f"/software/{component}/": "3 counted apart",
        "/dashboards/places/": "3 counted apart",
        f"/dashboards/server/?server={server}": "3 counted apart",
        f"/servers/{server}/": "3 counted apart",
        f"/installations/{kernel.pk}/cves/": "CVEs counted apart: 3",
        "/cves/CVE-2026-0011/": "Counted apart, kernel without a known package",
    }
    for url, text in urls.items():
        assert text in admin_client.get(url).content.decode(), url
    assert "Counted apart" not in admin_client.get(f"/cves/{URGENT}/").content.decode()


def test_the_filters_find_them(kernel, admin_client):
    """`No version matches` would hide them."""
    Epss.objects.exclude(cve__in=LOW).delete()
    assert "3 counted apart" in admin_client.get("/software/?cves=4").content.decode()
    Installation.objects.update(source_package="kernel")
    page = admin_client.get("/cves/?counted=apart").content.decode()
    assert "No CVE counted apart matches." in page and "No open CVE" not in page


def lines(page, start, end):
    return [part.partition(end)[0] for part in page.split(start)[1:]]


def test_the_rankings_say_it(kernel, admin_client):
    """On the line itself, beside its total."""
    page = admin_client.get("/").content.decode()
    rows = [
        row
        for part in lines(page, '<ol class="ranking">', "</ol>")
        for row in lines(part, "<li>", "</li>")
    ]
    assert len(rows) == 2
    assert all("<strong>3</strong>" in row and "3 counted apart" in row for row in rows)


def test_a_ranking_never_leaves_one_out(make, install, admin_client):
    """Without open CVE, but with some counted apart: the first one after those that have some."""
    row = make("web-2")
    score(LOW | KEPT)
    Result.objects.filter(cve=EXPLOITED).delete()
    install("9.9", name="clean", server="web-1")
    page = admin_client.get("/")
    for name, label in (("software_ranking", "linux_kernel"), ("server_ranking", "web-2")):
        [found] = page.context[name]
        assert (found["label"], found["total"], found["apart"]) == (label, 0, 5)
    text = page.content.decode()
    for part in lines(text, '<ol class="ranking">', "</ol>"):
        assert "<strong>0</strong>" in part and "5 counted apart" in part
    assert str(row.server) == "web-2"


def test_the_numbers_of_the_page_of_a_version(kernel):
    server = kernel.server
    sections = {name: [] for name in ("affected", "author", "review", "closed")}
    counts = services.details(server.release, kernel, sections)["counts"]
    assert sum(number for _, number, _ in counts) == len(KEPT)


def test_the_lists_of_a_version(kernel, show):
    server, page = show(kernel)
    assert "1 according to" not in server and "to review" not in server.partition("End of")[0]
    assert set(names_in(page, "apart")) == LOW
    assert set(names_in(page, "affected")) == KEPT
    assert 'id="review"' not in page and 'id="author"' not in page
    assert "To review" in page.partition('id="apart"')[2]  # its result is still displayed


def test_a_server_with_nothing_else_never_has_no_cve(make, admin_client):
    """`No open CVE` would be read as a good news."""
    row = make()
    score(LOW | KEPT)  # all of them are low now
    Result.objects.filter(cve=EXPLOITED).delete()
    [entry] = Fleet().checked
    assert not entry.found and len(entry.apart) == 5
    for url in (
        "/",
        "/cves/",
        "/software/",
        f"/software/{row.component_id}/",
        "/dashboards/places/",
        f"/dashboards/server/?server={row.server_id}",
        f"/servers/{row.server_id}/",
        f"/installations/{row.pk}/cves/",
    ):
        page = admin_client.get(url).content.decode()
        for text in ("No open CVE", "None found", "No CVE", "no open CVE"):
            assert text not in page, (url, text)
        assert "ounted apart" in page, url
    # Each line that has a number, and not only the top of the page.
    home, found = (admin_client.get(url).content.decode() for url in ("/", "/cves/"))
    assert "found for the first time on a version. The CVEs counted apart are not" in home
    assert "for this selection. <strong>CVEs counted apart: 5</strong>" in found
    assert "on a version. The CVEs counted apart are not included." in found
    assert "Last 30 days. The CVEs counted apart are not included." in found
    [total] = [row for row in lines(found, "<p>", "</p>") if row.startswith("0 open CVE")]
    assert "CVEs counted apart: 5" in total
    alone = admin_client.get("/cves/?counted=apart").content.decode()
    assert "The CVEs counted apart are not included" not in alone


def test_one_that_is_open_on_another_server_names_both(make, admin_client):
    """An Ubuntu beside a Debian: the line of the CVE spoke of the Debian only."""
    make("ubuntu")
    linked = make("debian")
    Installation.objects.filter(pk=linked.pk).update(source_package="kernel")
    found = {row.cve: row for row in dashboards.cves(Fleet())}
    assert all(len(found[cve].servers) == len(found[cve].apart_servers) == 1 for cve in LOW)
    assert not any(found[cve].apart_servers for cve in KEPT)
    page = admin_client.get("/cves/").content.decode()
    assert page.count("Counted apart on 1 other server<") == len(LOW)
    told = "Open CVEs that are also counted apart on other servers: 3."
    assert told in page and told in admin_client.get("/").content.decode()
    assert told in admin_client.get("/cves/?counted=apart").content.decode()  # an empty list
    assert told not in admin_client.get(f"/cves/?q={URGENT}").content.decode()
    rows = exported(admin_client, "/dashboards/export/cves/")
    assert told in str(rows)
    head = next(row for row in rows if "Names of the servers" in row)
    for row in rows[rows.index(head) + 1 :]:
        values = dict(zip(head, row, strict=False))
        if values["CVE"] in LOW:
            assert values["Names of the servers"] == "debian"
            assert values["Other servers where it is counted apart"] == "1"
            assert values["Names of these other servers"] == "ubuntu"
    assert told in str(exported(admin_client, "/dashboards/export/cves/?counted=apart"))


def test_a_ranking_prefers_it_to_those_without_any(make, install, admin_client):
    make("z-kernel")
    score(LOW | KEPT)
    Result.objects.filter(cve=EXPLOITED).delete()
    for number in range(9):
        install("9.9", name="clean", server=f"a-{number}")
    [found] = admin_client.get("/").context["server_ranking"]
    assert (found["label"], found["apart"]) == ("z-kernel", 5)


def test_a_ranking_says_who_is_left_out(make, install, admin_client):
    """Eight lines at most: the page gives the number of the others that have CVEs counted apart."""
    for number in range(8):
        make(f"web-{number}")
    others = "have CVEs counted apart, and are not in these lines"
    page = admin_client.get("/")
    assert len(page.context["server_ranking"]) == 8 and page.context["servers_left"] == 0
    assert others not in page.content.decode()
    make("web-8")
    page = admin_client.get("/")
    assert "1 other server has CVEs counted apart, and is not in these lines." in (
        page.content.decode()
    )
    make("web-9")
    install("9.9", name="clean", server="without-any")  # nothing is counted apart there
    page = admin_client.get("/")
    text = page.content.decode()
    assert page.context["servers_left"] == 2 and page.context["software_left"] == 0
    assert f"2 other servers {others}." in text and 'href="/cves/?counted=apart">See these' in text


def test_the_ranking_of_the_software_says_it_too(kernel, install, admin_client, monkeypatch):
    monkeypatch.setattr("dashboards.boards.TOP", 0)
    page = admin_client.get("/")
    assert page.context["software_left"] == 1
    assert "1 other software has CVEs counted apart" in page.content.decode()


def test_the_kernel_with_only_these_is_not_a_zero(make, install, admin_client):
    """Sorted by CVEs: with what is not known, before a real zero and before the others."""
    make("web-9")
    score(LOW | KEPT)
    Result.objects.filter(cve=EXPLOITED).delete()
    for sort in ("cves", "-cves"):
        page = admin_client.get(f"/software/?sort={sort}")
        assert page.context["page"][0].component.name == "linux_kernel"
        assert page.context["sorting"].unknown >= 1
        assert "some are counted apart" in page.content.decode()


def test_the_chart_of_the_home_page_says_it(kernel, admin_client):
    page = admin_client.get("/").content.decode()
    assert "on the same day. The CVEs counted apart are not included." in page


def test_scores_without_a_date_set_nothing_apart(kernel):
    EpssFile.objects.update(published_at=None)
    assert not Fleet().apart
    EpssFile.objects.all().delete()
    assert not Fleet().apart


@pytest.mark.parametrize("table", ["software", "places", "server"])
def test_a_line_of_a_file_never_says_only_zero(make, admin_client, table):
    row = make()
    score(LOW | KEPT)
    Result.objects.filter(cve=EXPLOITED).delete()
    query = f"?server={row.server_id}" if table == "server" else ""
    rows = exported(admin_client, f"/dashboards/export/{table}/{query}")
    head = next(row for row in rows if "Open CVEs" in row)
    values = dict(zip(head, rows[rows.index(head) + 1], strict=False))
    assert values["Counted apart: kernel without a known package"] == "5"
    assert values["Are the CVEs complete?"] == "No"
    assert "counted apart, not with the open ones" in values["Why the CVEs are not complete"]
    listed = str(exported(admin_client, "/dashboards/export/cves/"))
    assert "that are not in this list: 5." in listed


def test_an_answer_of_the_api_never_says_only_zero(make, client):
    row = make()
    score(LOW | KEPT)
    Result.objects.filter(cve=EXPLOITED).delete()
    get = reader(client, row.server)
    [one] = get(f"servers/{row.server_id}/components/")["results"]
    assert (one["cves"]["open"], one["cves"]["counted_apart"]) == (0, 5)
    assert not one["cves"]["is_complete"] and one["cves"]["not_checked"]
    [version] = get("software/?q=linux")["results"][0]["versions"]
    assert (version["open_cves"], version["cves_counted_apart"]) == (0, 5)
    assert not version["is_complete"]
    found = get(f"servers/{row.server_id}/cves/")
    assert {item["state"] for item in found["results"]} == {"counted_apart"}
    assert not found["is_complete"]


def test_a_message_never_says_only_zero(make, hook):
    hook.choose("cve")
    make()
    score(LOW | KEPT)
    Result.objects.filter(cve=EXPLOITED).delete()
    [(_, text)] = hook.look()
    assert "linux_kernel 1.2.0, 5 CVEs counted apart" in text
    assert Delivery.objects.get().title == "LifecycleGuard: 5 CVEs counted apart"


def test_a_marked_cve_is_not_apart_any_more(kernel, mark, show):
    mark(kernel, "CVE-2026-0011")
    [entry] = Fleet().checked
    assert entry.marked.keys() == {"CVE-2026-0011"} and len(entry.apart) == 2
    server, page = show(kernel)
    assert "2 counted apart" in server and "1 marked as not concerned" in server
    assert len(names_in(page, "apart")) == 2
    assert "3 affect this version" in server and "according to" not in server.partition("NVD,")[0]


# Files and API


def exported(client, url):
    answer = client.post(url, {"format": "csv"})
    text = b"".join(answer.streaming_content).decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text), delimiter=";" if ";" in text[:400] else ","))


@pytest.mark.parametrize("table", ["software", "places", "server"])
def test_the_files_have_a_column(kernel, admin_client, table):
    query = f"?server={kernel.server_id}" if table == "server" else ""
    rows = exported(admin_client, f"/dashboards/export/{table}/{query}")
    head = next(row for row in rows if "Open CVEs" in row)
    values = dict(zip(head, rows[rows.index(head) + 1], strict=False))
    assert values["Open CVEs"] == "3"
    assert values["Counted apart: kernel without a known package"] == "3"
    assert values["Are the CVEs complete?"] == "No"
    assert "counted apart, not with the open ones" in values["Why the CVEs are not complete"]


def test_the_file_of_the_cves(kernel, admin_client):
    text = str(exported(admin_client, "/dashboards/export/cves/"))
    assert "that are not in this list: 3." in text and "CVE-2026-0011" not in text
    text = str(exported(admin_client, "/dashboards/export/cves/?counted=apart"))
    assert "CVE-2026-0011" in text and URGENT not in text


def reader(client, server):
    tag = Tag.objects.create(name="all")
    tag.servers.add(server)
    token = Token(name="x", created_by="x", expires_on=timezone.now() + timedelta(days=9))
    header = {"HTTP_AUTHORIZATION": f"Bearer {token.renew()}"}
    token.save()
    token.tags.add(tag)

    return lambda url: client.get(f"/api/v1/{url}", **header).json()


def test_the_api(kernel, client):
    get = reader(client, kernel.server)
    server = f"servers/{kernel.server_id}"
    [one] = get(f"{server}/components/")["results"]
    assert (one["cves"]["open"], one["cves"]["counted_apart"]) == (3, 3)
    assert not one["cves"]["is_complete"]
    found = get(f"{server}/cves/")
    states = {row["cve"]: row["state"] for row in found["results"]}
    assert states == dict.fromkeys(KEPT, "open") | dict.fromkeys(LOW, "counted_apart")
    assert get("cves/CVE-2026-0011/")["states"]["counted_apart"] == 1
    assert get("cves/CVE-2026-0011/")["results"][0]["state"] == "counted_apart"
    [version] = get("software/?q=linux")["results"][0]["versions"]
    assert (version["open_cves"], version["cves_counted_apart"]) == (3, 3)
    assert not version["is_complete"]


# Notifications


@pytest.mark.parametrize("threshold", [1, 4])
def test_the_message_has_the_number(make, hook, threshold):
    """Whatever the threshold: nobody would know that some CVEs are not told one by one."""
    hook.choose("cve", threshold=threshold)
    make()
    [(_, text)] = hook.look()
    assert URGENT in text and EXPLOITED in text
    assert "linux_kernel 1.2.0, 3 CVEs counted apart" in text
    assert "not told one by one" not in text  # the number is there once
    assert not any(name in text for name in LOW)
    assert Delivery.objects.get().count == (2 if threshold == 1 else 3)  # it is not a CVE
    assert hook.look() == []  # told once


def test_a_cve_that_becomes_urgent_is_told(make, hook):
    hook.choose("cve")
    make()
    hook.look()
    Epss.objects.filter(cve="CVE-2026-0011").update(score=0.8, percentile=0.99)
    [(_, text)] = hook.look()
    assert "CVE-2026-0011 P1 urgent" in text and URGENT not in text
    assert text.endswith(
        "Counted apart, not told one by one: 2 CVEs, kernel without a known package."
    )
    # It goes back apart, and is urgent again: it was already told, and never fixed.
    score()
    assert hook.look() == []
    Epss.objects.filter(cve="CVE-2026-0011").update(score=0.8, percentile=0.99)
    assert hook.look() == []


def test_a_cve_of_the_kernel_that_becomes_exploited_is_told(make, hook, publish):
    hook.choose("cve")
    make()
    hook.look()
    publish(
        cve(
            "CVE-2026-0010",
            cisaExploitAdd="2026-12-20",
            modified="2026-12-27T12:00:00.000",
            **nvd(cpe(versionEndExcluding="1.4")),
        )
    )
    [(_, text)] = hook.look()
    assert "CVE-2026-0010 P1 urgent, known to be exploited" in text


def test_another_server_is_told(make, hook):
    hook.choose("cve")
    make()
    hook.look()
    make("web-2")
    [(_, text)] = hook.look()
    assert "3 CVEs counted apart, kernel without a known package (web-2)" in text


def test_a_message_only_counts_the_servers_it_can_name(make, hook, add):
    seen, tag = add("seen", {}), Tag.objects.create(name="seen")
    tag.servers.add(seen)
    hook.choose("cve", is_limited=True, tags=[tag])
    make("hidden")
    assert hook.look() == []
    make("seen")
    [(_, text)] = hook.look()
    assert "(seen)" in text and "hidden" not in text


def test_a_long_message_keeps_the_number():
    """It is after the CVEs known to be exploited, and before the others."""
    many = [events.Item(str(n), f"CVE {n}", frozenset([1]), order=(True, 2, n)) for n in range(40)]
    apart = events.Item("a", "kernel apart", frozenset([1]), order=(True,), apart=frozenset(["x"]))
    lines = events.select([*many, apart], {}).lines
    message = events.messages(events.CVE, events.ALL, lines, {1: "web-1"}, note="The note")[0]
    assert "kernel apart" in message.text and message.count == 40
    assert "The note" not in message.text
    # More of them, all exploited: its own line is cut, and the note replaces it.
    urgent = [replace(item, order=(False, *item.order[1:])) for item in many]
    lines = events.select([*urgent, apart], {}).lines
    message = events.messages(events.CVE, events.ALL, lines, {1: "web-1"}, note="The note")[0]
    assert "kernel apart" not in message.text and message.text.endswith("The note")
    assert "1 other line of CVEs counted apart, on 1 server: see" in message.text


@pytest.mark.parametrize("urgent", [0, 29])
def test_a_line_that_is_cut_is_told(urgent):
    """It is recorded as told: nothing would ever speak of this kernel again."""
    items = [
        events.Item(str(n), f"CVE {n}", frozenset([1]), order=(False, n)) for n in range(urgent)
    ]
    items += [
        events.Item(f"k{n}", f"kernel {n}", frozenset([n]), order=(True,), apart=frozenset(["x"]))
        for n in range(1, 36)
    ]
    names = {n: f"web-{n}" for n in range(1, 36)}
    lines = events.select(items, {}).lines
    message = events.messages(events.CVE, events.ALL, lines, names, note="The note")[0]
    shown = message.text.count("- kernel ")
    assert shown == events.MAX_LINES - urgent
    left = 35 - shown
    assert f"{left} other lines of CVEs counted apart, on {left} servers" in message.text


def test_a_message_never_says_zero(make, hook):
    """Such as after the update that adds this number: everything else was already told."""
    hook.choose("cve", title="{{ count }} new CVEs on {{ servers }}: {{ what }}")
    make()
    hook.look()
    hook.contact.notifications.get().known.filter(key__endswith=":apart").delete()
    [(_, text)] = hook.look()
    assert URGENT not in text and "3 CVEs counted apart" in text
    last = Delivery.objects.order_by("-pk")[0]
    assert last.title == "3 new CVEs on 1 server: 3 CVEs counted apart" and last.count == 3
    assert events.apart_line(1).startswith("1 CVE counted")


def test_another_kernel_on_the_same_server_is_told(make, hook):
    hook.choose("cve")
    row = make()
    hook.look()
    Installation.objects.filter(pk=row.pk).update(ended_at=timezone.now())
    make(version="1.3.0")
    [(_, text)] = hook.look()
    assert "linux_kernel 1.3.0, 3 CVEs counted apart" in text


def test_a_message_does_not_count_what_it_ignores(kernel, hook):
    """Neither the software that the notification ignores, nor the servers that it cannot name."""
    news = watch.read(hook.add("cve"), timezone.now())
    assert watch._number_apart(news, None, ()) == 3
    assert watch._number_apart(news, None, {kernel.component_id}) == 0
    assert watch._number_apart(news, frozenset([kernel.server_id]), ()) == 3
    assert watch._number_apart(news, frozenset([0]), ()) == 0
