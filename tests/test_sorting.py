"""Sorting by column: on the whole list, the same for the file, and the unknown first."""

# ruff: noqa: F811

import csv
import io
import random
import re
from datetime import timedelta
from itertools import pairwise
from types import SimpleNamespace

import pytest
from django.utils import timezone

from accounts.roles import Role
from catalog.models import Component
from collect.models import Installation
from config.sorting import Column, Ordered, Sorting
from dashboards import boards, columns, tables
from dashboards.columns import Line, urgency
from dashboards.fleet import FIELDS, Entry, apart_of, has_apart
from dashboards.services import CveRow
from exemptions.services import Found
from inventory import search
from inventory.models import Server, Tag
from jobs.models import Job
from lifecycle.models import ProductMatch
from lifecycle.state import EolState, State
from matching.versions import order
from nvd.models import Vulnerability
from scores.models import Epss, EpssFile
from scores.rules import Priority
from vulns.models import CheckedPackage
from vulns.rules import RULES

from .test_dashboards import add, dates, install  # noqa: F401
from .test_eol_server import product

PACKAGE = {"origin": "package", "provider": "distribution"}


@pytest.fixture
def park(add, dates):
    """Versions with P1, only P4, no CVE, and not checked. Dates in the past, soon, and unknown."""
    now = timezone.now()

    def package(server, name, version):
        source = {"source_package": name, "source_version": version}
        install(server, name, version, **PACKAGE, **source)

    everything = add("all", {"tool": "1.5"})
    install(everything, "tool", "2.0")
    install(everything, "tool", "latest")
    first, second = add("s1", {"tool": "1.5"}), add("S2", {"tool": "2.0"})
    third = add("s3", {"tool": "2.0"})
    add("s4", {"tool": "latest"})
    add("s5", {}, age=None)
    for server, name, version in (
        *[(everything, "alpha", "1.10"), (everything, "alpha", "1.9"), (everything, "beta", "2.0")],
        *[(first, "alpha", "1.9"), (second, "alpha", "1.10"), (third, "beta", "2.0")],
    ):
        package(server, name, version)
    values = {"release": "debian:trixie", "rules": RULES}
    values |= {"seen_at": now, "imported_at": now, "dated_at": now}
    checked = {
        key: CheckedPackage.objects.create(package=key[0], version=key[1], **values)
        for key in (("alpha", "1.9"), ("alpha", "1.10"), ("beta", "2.0"))
    }
    found = [(("alpha", "1.10"), 1, 5), (("alpha", "1.9"), 2, 3), (("alpha", "1.10"), 2, 3)]
    found += [(("alpha", "1.9"), number, days) for number, days in ((3, 9), (4, 1), (5, 7))]
    for key, number, days in found:
        opened = {"kind": "open", "is_minor": False, "opened_at": now - timedelta(days=days)}
        checked[key].findings.create(cve=f"CVE-2026-000{number}", **opened)
    EpssFile.objects.create(model="x", published_at=now, imported_at=now, entries=1)
    for number, score in ((1, 0.5), (2, 0.0001), (3, 0.0002), (4, 0.0003)):  # none for the last one
        Epss.objects.create(cve=f"CVE-2026-000{number}", score=score, percentile=score)
    for number, cvss in ((1, 5.0), (2, 9.8), (3, 0.0)):
        score = {"source": "nvd@nist.gov", "type": "Primary", "version": "3.1", "score": cvss}
        content = {"exploited": "", "scores": [score]}
        values = {"published_at": now, "modified_at": now, "content": content}
        Vulnerability.objects.create(cve=f"CVE-2026-000{number}", **values)
    old = dict(zip(["s1", "S2", "s3", "s4"], [4, 3, 2, 1], strict=True))
    for name, days in old.items():
        rows = Installation.objects.filter(server__name=name)
        rows.update(first_seen=now - timedelta(days=days))
    Server.objects.filter(name="s1").update(connection_status="ok")
    Server.objects.filter(name="S2").update(connection_status="unreachable", is_suspended=True)
    Server.objects.filter(name="s3").update(connection_status="host_key_changed")
    Server.objects.filter(name="s4").update(pending_host_key="ssh-ed25519 AAAA")
    return everything


# {list: (address, name of the table of the file, what identifies a line of the page)}
def _version(row):
    return f"{row.component} {row.version}"


def _installed(item):
    return f"{item['row'].component} {item['row'].version}"


LISTS = {
    "servers": ("/servers/", "servers", lambda page: [row.name for row in page["page"]]),
    "software": ("/software/", "software", lambda page: [_version(row) for row in page["page"]]),
    "eol": (
        "/dashboards/eol/",
        "end-of-life",
        lambda page: [_version(item["version"]) for item in page["rows"]],
    ),
    "server": (
        "/dashboards/server/",
        "server",
        lambda page: [_installed(item) for item in page["rows"]],
    ),
    "places": (
        "/dashboards/places/",
        "places",
        lambda page: [f"{item['row'].server} {_installed(item)}" for item in page["rows"]],
    ),
    "cves": ("/cves/", "cves", lambda page: [row.cve[-1] for row in page["page"]]),
}
SORTED = {
    "servers": search.COLUMNS,
    "software": columns.SOFTWARE,
    "eol": columns.END_OF_LIFE,
    "server": columns.SERVER_SOFTWARE,
    "places": columns.places(False),
    "cves": columns.CVE_LIST,
}
A9, A10, B, T1, T2, LATEST = (
    "alpha 1.9",
    "alpha 1.10",
    "beta 2.0",
    "tool 1.5",
    "tool 2.0",
    "tool latest",
)
VERSIONS = {
    # (what is not known, the others in ascending order, in descending order)
    "component": ([], [A9, A10, B, LATEST, T1, T2], [LATEST, T1, T2, B, A9, A10]),
    # The versions of a software stay together, and the software in the same order.
    "version": ([LATEST], [A9, A10, B, T1, T2], [A10, A9, B, T2, T1]),
    "eol": ([A9, A10, B, LATEST], [T1, T2], [T2, T1]),
    # One P1 is before several P4. Nothing found in a complete comparison is a real zero.
    "cves": ([LATEST, T1, T2], [B, A9, A10], [A10, A9, B]),
}
EXPECTED = {
    "servers": {
        "name": ([], ["all", "s1", "S2", "s3", "s4", "s5"], ["s5", "s4", "s3", "S2", "s1", "all"]),
        "eol": (["s4", "s5"], ["all", "s1", "S2", "s3"], ["S2", "s3", "all", "s1"]),
        "status": (
            [],
            ["all", "s1", "s3", "s4", "s5", "S2"],
            ["S2", "all", "s1", "s3", "s4", "s5"],
        ),
        "connection": (["all", "s5"], ["s4", "s3", "S2", "s1"], ["s1", "S2", "s3", "s4"]),
    },
    "software": VERSIONS
    | {"servers": ([], [LATEST, A9, A10, B, T1, T2], [T2, A9, A10, B, LATEST, T1])},
    "eol": {name: VERSIONS[name] for name in ("component", "version", "eol")}
    | {"servers": ([], [A9, A10, B, LATEST, T1, T2], [T2, A9, A10, B, LATEST, T1])},
    "server": VERSIONS,
    "cves": {
        "priority": (["5"], ["4", "3", "2", "1"], ["1", "4", "3", "2"]),
        "severity": (["5", "4"], ["3", "1", "2"], ["2", "1", "3"]),
        "first": ([], ["3", "5", "1", "2", "4"], ["4", "2", "1", "5", "3"]),
        "servers": ([], ["5", "4", "3", "1", "2"], ["2", "1", "5", "4", "3"]),
    },
}
CASES = [(name, column) for name, found in SORTED.items() for column in found]


def address(name, park, sort):
    query = f"server={park.pk}&" if name == "server" else ""
    return f"{LISTS[name][0]}?{query}sort={sort}"


def read(client, name, park, sort):
    response = client.get(address(name, park, sort))
    return LISTS[name][2](response.context), response


@pytest.mark.parametrize(
    ("name", "column"), [(name, column) for name, column in CASES if name != "places"]
)
def test_each_column_both_ways(park, admin_client, name, column):
    unknown, up, down = EXPECTED[name][column]
    for sort, known in ((column, up), (f"-{column}", down)):
        found, response = read(admin_client, name, park, sort)
        assert sorted(found[: len(unknown)]) == sorted(unknown), sort
        rest = found[len(unknown) :]
        assert same_order(name, column, rest, known), (sort, found)
        assert response.context["sorting"].unknown == len(unknown)


def same_order(name, column, found, expected):
    """Lines with the same value keep the usual order of the list, whatever it is."""
    ties = {
        ("servers", "status"): [{"all", "s1", "s3", "s4", "s5"}],
        ("servers", "eol"): [{"all", "s1"}, {"S2", "s3"}],
        ("software", "servers"): [{A9, A10, B, LATEST, T1, T2} - {T2}],
        ("eol", "servers"): [{A9, A10, B, LATEST, T1, T2} - {T2}],
        ("software", "component"): [{A9, A10}, {LATEST, T1, T2}],
        ("eol", "component"): [{A9, A10}, {LATEST, T1, T2}],
        ("server", "component"): [{A9, A10}, {LATEST, T1, T2}],
        ("cves", "priority"): [{"2", "3", "4"}],
        ("cves", "servers"): [{"1", "3", "4", "5"}],
    }.get((name, column), [])
    place = {row: min(own) for own in ties for row in own}
    return [place.get(row, row) for row in found] == [place.get(row, row) for row in expected]


PLACES = {
    "server": lambda text: text.split()[0].lower(),
    "component": lambda text: text.split()[1],
    "date": lambda text: {"all": 60, "s1": 4, "S2": 3, "s3": 2, "s4": 1}[text.split()[0]],
}


@pytest.mark.parametrize("column", columns.places(False))
def test_each_column_of_the_places(park, admin_client, column):
    for is_descending in (False, True):
        sort = f"-{column}" if is_descending else column
        found, response = read(admin_client, "places", park, sort)
        assert len(set(found)) == len(found) == 13
        if column in PLACES:
            keys = [PLACES[column](text) for text in found]
            if column == "date":
                keys = [-key for key in keys]
            assert keys == sorted(keys, reverse=is_descending)
            continue
        # The same as for the versions, with several lines for each one.
        unknown, up, down = VERSIONS[column]
        short = [text.partition(" ")[2] for text in found]
        number = sum(text in unknown for text in short)
        assert set(short[:number]) == set(unknown)
        assert list(dict.fromkeys(short[number:])) == (down if is_descending else up)
        assert response.context["sorting"].unknown == number


@pytest.mark.parametrize(("name", "column"), CASES)
def test_the_file_has_the_order_of_the_page(park, admin_client, name, column):
    for sort in (column, f"-{column}"):
        found, response = read(admin_client, name, park, sort)
        query = address(name, park, sort).partition("?")[2]
        answer = admin_client.post(
            f"/dashboards/export/{LISTS[name][1]}/?{query}", {"format": "csv"}
        )
        text = b"".join(answer.streaming_content).decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text), delimiter=";" if ";" in text[:400] else ","))
        empty = next(number for number, row in enumerate(rows) if not row)
        about, head, lines = rows[:empty], rows[empty + 1], rows[empty + 2 :]
        cells = {
            "servers": ["Name"],
            "cves": ["CVE"],
            "places": ["Server", "Component", "Version"],
        }.get(name, ["Component", "Version"])
        own = [" ".join(row[head.index(cell)] for cell in cells) for row in lines]
        assert own == ([f"CVE-2026-000{one}" for one in found] if name == "cves" else found)
        sorting = response.context["sorting"]
        assert ["Sorted by", f"{sorting.column.label}, {sorting.direction}"] in about
        told = f"Lines at the top because this value is not known: {sorting.unknown}."
        assert (told in str(about)) == bool(sorting.unknown)
        assert (sorting.column.unknown in str(about)) or not sorting.unknown


@pytest.mark.parametrize(("name", "column"), CASES)
def test_the_page_says_why_these_lines_are_first(park, admin_client, name, column):
    for sort, direction in ((column, "ascending"), (f"-{column}", "descending")):
        _, response = read(admin_client, name, park, sort)
        page, sorting = response.content.decode(), response.context["sorting"]
        assert f"<strong>{sorting.column.label}</strong>, {direction}." in page
        assert page.count(f'aria-sort="{direction}"') == 1
        assert page.count("aria-sort=") == len(SORTED[name])
        told = "because this value is not known."
        assert (told in page) == bool(sorting.unknown)
        if sorting.unknown:
            number = "line of" if sorting.unknown == 1 else f"{sorting.unknown} lines of"
            assert f"The first {number} the list" in page
            assert sorting.column.unknown in page and "in both directions" in page
        assert "This page does not know this filter" not in page


def test_a_column_that_can_be_unknown_says_why():
    """A key can give None: `unknown` is then displayed."""
    never = {"name", "status", "component", "server", "servers", "date"}
    for name, found in SORTED.items():
        for key, column in found.items():
            assert bool(column.unknown) == (key not in never), (name, key)


# The address


def test_the_links_of_the_titles(park, admin_client):
    page = admin_client.get("/software/?q=a&page=1&sort=-cves").content.decode()
    links = re.findall(r'aria-sort="\w+"><a href="\?([^"]*)"', page)
    assert links == [
        "q=a&amp;sort=component",
        "q=a&amp;sort=version",
        "q=a&amp;sort=eol",
        "q=a&amp;sort=cves",  # the other direction
        "q=a&amp;sort=-servers",  # the largest number first
    ]
    assert '<input type="hidden" name="sort" value="-cves">' in page  # a new filter keeps it
    assert 'href="?q=a"' in page  # the usual order


@pytest.mark.parametrize("name", LISTS)
@pytest.mark.parametrize("sort", ["nothing", "--eol", "-", "<b>x</b>", "eol,name"])
def test_a_column_that_does_not_exist(park, admin_client, name, sort):
    usual, _ = read(admin_client, name, park, "")
    found, response = read(admin_client, name, park, sort)
    page = response.content.decode()
    assert found == usual and "cannot be sorted by the column of this address" in page
    assert "<b>x</b>" not in page and 'name="sort"' not in page
    query = address(name, park, sort).partition("?")[2]
    answer = admin_client.post(
        f"/dashboards/export/{LISTS[name][1]}/?{query}", {"format": "csv"}, follow=True
    )
    assert "Nothing was exported: this list cannot be sorted" in answer.content.decode()


def test_a_list_that_is_not_sorted_refuses_it(park, admin_client):
    page = admin_client.get("/changes/?sort=name").content.decode()
    assert "This page does not know this filter of its address: sort." in page


def test_what_is_no_longer_installed(park, admin_client):
    now = timezone.now()
    for days, name in enumerate(("s1", "S2", "s3"), 1):
        rows = Installation.objects.filter(server__name=name, component__name="tool")
        rows.update(ended_at=now - timedelta(days=days))
    url = "/dashboards/places/?status=removed&sort="
    names = {sort: [i["row"].server.name for i in admin_client.get(url + sort).context["rows"]]
             for sort in ("date", "-date", "eol", "-server")}  # fmt: skip
    assert names["date"] == ["s3", "S2", "s1"] and names["-date"] == ["s1", "S2", "s3"]
    assert names["eol"][0] == "s1" and names["-server"] == ["s3", "S2", "s1"]
    text = admin_client.get(f"{url}date").content.decode()
    assert "3 installations that ended." in text and "most recent first" not in text
    # Their CVEs are not counted: a number would be read as zero.
    page = admin_client.get(f"{url}cves").content.decode()
    assert "cannot be sorted by the column" in page and "sort=-cves" not in page


# Several pages, filters and rights


def test_every_line_is_on_one_page(add, admin_client):
    names = [f"web-{number:03}" for number in range(120)]
    random.Random(1).shuffle(names)
    for name in names:
        add(name, {"tool": f"1.{int(name[-3:])}"})
    for url, read_names in (
        ("/servers/?sort=name", lambda page: [row.name for row in page["page"]]),
        ("/servers/?sort=status", lambda page: [row.name for row in page["page"]]),
        ("/servers/?sort=eol", lambda page: [row.name for row in page["page"]]),
        ("/dashboards/places/?sort=version", lambda p: [i["row"].server.name for i in p["rows"]]),
        ("/dashboards/places/?sort=cves", lambda p: [i["row"].server.name for i in p["rows"]]),
    ):
        pages = [read_names(admin_client.get(f"{url}&page={n}").context) for n in (1, 2, 3)]
        assert [len(own) for own in pages] == [50, 50, 20]
        assert sorted(sum(pages, [])) == sorted(names), url
        if "cves" not in url:
            assert sum(pages, []) == sorted(names)
    page = admin_client.get("/servers/?sort=-name&page=2").content.decode()
    assert "sort=-name&amp;page=3" in page or "page=3&amp;sort=-name" in page


def test_with_the_filters(park, admin_client):
    found, _ = read(admin_client, "servers", park, "-name&state=ending")
    assert found == ["s3", "S2"]
    found, _ = read(admin_client, "software", park, "-version&q=alpha")
    assert found == [A10, A9]
    found, _ = read(admin_client, "cves", park, "-severity&priority=4")
    assert found == ["4", "2", "3"]


def test_the_collection_of_all_accepts_the_order(park, admin_client):
    admin_client.post("/servers/collect/?sort=-name&state=ending", {"action": "all"})
    assert set(Job.objects.filter(status="queued").values_list("server__name", flat=True)) == {"s3"}


@pytest.mark.tag_rights
def test_only_the_visible_servers(park, client, make_user):
    user, tag = make_user("vera", Role.VIEWER), Tag.objects.create(name="own")
    tag.servers.set(Server.objects.filter(name__in=["s1", "s4"]))
    user.tags.add(tag)
    client.force_login(user)
    for sort in ("name", "eol", "status", "connection"):
        found, _ = read(client, "servers", park, sort)
        assert sorted(found) == ["s1", "s4"]
    for sort in columns.places(False):
        found, _ = read(client, "places", park, sort)
        assert {text.split()[0] for text in found} == {"s1", "s4"}


# Rules


def test_the_order_of_the_versions():
    texts = ["1.2.0a1", "1.2.0-beta2", "1.2.0rc1", "1.2.0rc10", "1.2", "1.2.0a", "1.2.0b"]
    texts += ["1.2.0-9", "1.2.0-10", "1.2.0p1", "1.2.1", "1.9", "1.10", "v2.0", "10.0", "2024.1"]
    keys = [order(text) for text in texts]
    # The letter of OpenSSL, 1.2.0a, comes after 1.2.0, unlike the alpha 1.2.0a1.
    ranks = {text: key for text, key in zip(texts, keys, strict=True)}
    assert None not in keys
    assert [t for t in sorted(texts, key=ranks.get) if t not in ("1.2.0-9", "1.2.0-10")] == [
        t for t in texts if t not in ("1.2.0-9", "1.2.0-10")
    ]
    assert ranks["1.2.0-9"] < ranks["1.2.0-10"]
    assert order("1.10.0") == order("1.10") and order("1.10.0") > order("1.9.9")
    for text in ("latest", "", "stable", "sha256:abc", "2.4.41 and earlier"):
        assert order(text) is None


def test_any_two_versions_can_be_compared():
    chance, texts = random.Random(2), []
    for _ in range(400):
        text = ".".join(str(chance.randint(0, 30)) for _ in range(chance.randint(1, 4)))
        texts.append(
            text + chance.choice(["", "", "rc1", "a", "b2", "-1", "-1ubuntu3.4", "p2", "+x"])
        )
    keys = sorted(order(text) for text in texts)
    assert all(one <= two for one, two in pairwise(keys))


def entry(found=(), apart=(), doubts=(), only_fixed=False):
    def cves(levels, name):
        return {
            f"{name}{number}": Found("open", [], False, Priority(level), None)
            for number, level in enumerate(levels)
        }

    return Entry(
        "",
        None,
        [1],
        cves=SimpleNamespace(only_fixed=only_fixed),
        doubts=list(doubts),
        unsure=[],
        found=cves(found, "f"),
        marked={},
        minor={},
        apart=cves(apart, "a"),
    )


def test_a_zero_is_only_an_answer_when_everything_is_known():
    assert urgency(Line(entries=[entry()])) == (0, 0, 0, 0, 0)
    for own in (
        {"doubts": ["Not checked."]},  # 0, not complete
        {"apart": [4]},  # 0, and some counted apart
        {"only_fixed": True},  # a database that does not publish what has no fix
    ):
        assert urgency(Line(entries=[entry(**own)])) is None, own
        assert urgency(Line(entries=[entry(), entry(**own)])) is None, own
        # A number that is a minimum stays in its place: the line says that it is not complete.
        assert urgency(Line(entries=[entry(found=[1], **own)])) == (1, 0, 0, 0, 0)
    assert urgency(Line(entries=[entry()], is_active=False)) is None
    assert urgency(Line()) is None  # the comparison changed meanwhile
    urgent, many = entry(found=[1]), entry(found=[4] * 50 + [None, 2])
    assert urgency(Line(entries=[urgent])) > urgency(Line(entries=[many])) == (0, 1, 0, 1, 50)


def test_a_state_that_is_not_known_has_no_date():
    today = timezone.now().date()
    known = EolState(State.ENDED, date=today)
    assert columns.end_of_life(Line(eol=known)) == today
    assert columns.end_of_life(Line(eol=EolState(State.UNKNOWN, date=today))) is None
    assert columns.end_of_life(Line(eol=EolState(State.SUPPORTED))) is None
    assert columns.end_of_life(Line()) is None


def test_unknown_first_and_equal_values_in_their_order():
    rows = [("a", 2), ("b", None), ("c", 1), ("d", 2), ("e", None), ("f", 0)]
    found = {"n": Column("N", lambda row: row[1], unknown="x")}
    for text, expected in (("n", "befcad"), ("-n", "beadcf"), ("", "abcdef")):
        sorting = Sorting(found, text)
        assert "".join(name for name, _ in sorting.apply(rows)) == expected
        assert sorting.unknown == (2 if text else 0)


def test_the_usual_order_has_the_order_of_the_versions(park):
    found = tables.software({}).rows
    assert [_version(row) for row in found] == [A9, A10, B, LATEST, T1, T2]


def test_only_the_lines_of_a_page_are_read(park, admin_client, django_assert_max_num_queries):
    with django_assert_max_num_queries(45):
        admin_client.get("/dashboards/places/?sort=cves")


# What the review of this lot found


def test_a_zero_or_a_supported_state_that_is_too_old_is_not_known(park, admin_client):
    long_ago = timezone.now() - timedelta(days=200)
    Job.objects.filter(server__name="s3").update(started_at=long_ago, finished_at=long_ago)
    Installation.objects.filter(server=park, component__name="beta").delete()  # only on s3 now
    for sort in ("cves", "-cves"):
        for name, line in (("software", B), ("places", f"s3 {B}")):
            found, response = read(admin_client, name, park, sort)
            assert found.index(line) < response.context["sorting"].unknown, (name, sort)
    # One server that is collected is enough to know the number of a version.
    line = Line(entries=[entry()])
    assert urgency(line) is not None
    line.is_old = True
    assert urgency(line) is None
    row = {"state": SimpleNamespace(state=State.SUPPORTED, is_old=False)}
    assert search.COLUMNS["eol"].key(row) == 2
    row["state"].is_old = True
    assert search.COLUMNS["eol"].key(row) is None
    row["state"].state = State.ENDED  # it does not become supported by itself
    assert search.COLUMNS["eol"].key(row) == 0


def test_the_end_of_life_of_what_is_no_longer_installed(park, admin_client):
    """Read in another way than on the page, for the whole list: the answers are the same."""
    rows = Installation.objects.filter(component__name__in=["tool", "alpha"])
    rows.update(ended_at=timezone.now())
    url = "/dashboards/places/?status=removed&sort="
    for sort in ("eol", "-eol"):
        page = admin_client.get(url + sort).context
        dates = [columns.end_of_life(Line(eol=item["eol"])) for item in page["rows"]]
        number = page["sorting"].unknown
        assert 0 < number < len(dates) and set(dates[:number]) == {None}
        known = dates[number:]
        assert None not in known and len(set(known)) == 2
        assert known == sorted(known, reverse=sort == "-eol")


def test_the_states_of_a_whole_list_are_those_of_the_page(park):
    """With a package, whose state follows the system of its server."""
    ProductMatch.objects.create(
        component=Component.objects.create(name="debian"),
        product=product("debian", "Debian", ("13", timezone.now().date() + timedelta(days=500))),
    )
    for name in ("s1", "S2"):
        install(Server.objects.get(name=name), "debian", "13.1")
    rows = Installation.objects.filter(component__name__in=["tool", "alpha", "beta"])
    rows.update(ended_at=timezone.now())
    rows = list(rows)
    keys = [(row.server_id, tuple(getattr(row, name) for name in FIELDS)) for row in rows]
    expected = [item["eol"] for item in boards.former(rows)]
    assert boards.former_states(keys) == expected
    packages = {str(eol) for row, eol in zip(rows, expected, strict=True) if row.name == "alpha"}
    assert len(packages) == 2  # the system of the server is known, or not


def test_the_cost_of_the_whole_list(park, django_assert_max_num_queries):
    rows = Installation.objects.filter(component__name__in=["tool", "alpha"])
    rows.update(ended_at=timezone.now())
    with django_assert_max_num_queries(25):
        found = tables.places({"status": "removed"}, "eol")
        assert len(found.rows) == 11


@pytest.mark.parametrize(
    "text",
    ["9.0.0-preview.7", "9.0.0-rc.1.24431.7", "9.0-alpha.1.2", "9.0-rc1-alpine", "9.0.0~rc1-2"]
    + ["9.0-SNAPSHOT", "9.0-dev", "9.0-M1", "9-ea", "9.0rc1.dev2", "9.0-beta", "9.0a1", "9.0b3"],
)
def test_what_comes_before_the_final_version(text):
    assert order("8.9") < order(text) < order("9.0") < order("9.0-alpine") < order("9.1")


def test_what_comes_after_it():
    texts = ["1.1.1", "1.1.1a", "1.1.1a-1", "1.1.1b", "1.1.1w", "1.1.2"]
    assert sorted(texts, key=order) == texts
    texts = ["9.0-alpha.2", "9.0-alpha.10", "9.0-preview.1", "9.0-rc.1", "9.0"]
    assert sorted(texts, key=order) == texts


def test_the_order_waits_for_a_server(park, admin_client):
    page = admin_client.get("/dashboards/server/?server=&sort=-version").content.decode()
    assert "This page does not know this filter" not in page
    assert '<input type="hidden" name="sort" value="-version">' in page


def test_a_way_out_of_an_order_that_became_impossible(park, admin_client):
    page = admin_client.get("/dashboards/places/?sort=-cves&status=removed").content.decode()
    assert "cannot be sorted by the column" in page
    assert '<a href="?status=removed">Usual order</a>' in page


def test_a_decommissioned_server_waits_for_no_key(park):
    row = {"connection_status": "", "pending_host_key": "x", "decommissioned_at": None}
    assert search.COLUMNS["connection"].key(row) is not None
    row["decommissioned_at"] = timezone.now()
    assert search.COLUMNS["connection"].key(row) is None


def test_a_line_that_is_deleted_meanwhile(park):
    keys = [*Server.objects.values_list("pk", flat=True)]
    keys.insert(1, 0)
    found = Ordered(Server.objects.all(), keys)
    assert [row.pk for row in found[:3]] == [keys[0], keys[2]]
    assert len(list(found.iterator(chunk_size=2))) == len(keys) - 1


def test_a_cve_that_is_open_elsewhere_is_not_apart():
    own, other = entry(apart=[4]), entry(found=[1])
    assert has_apart([own]) and has_apart([own, other])
    other.found |= own.apart
    assert not has_apart([own, other]) and not apart_of([own, other])
    assert not has_apart([other]) and not has_apart([])


def test_a_server_is_counted_once_for_a_cve():
    row = CveRow("CVE-2026-0001", None)
    row.entries, row.apart = [entry()], {1, 2}
    assert row.servers == {1} and row.apart_servers == {2}
