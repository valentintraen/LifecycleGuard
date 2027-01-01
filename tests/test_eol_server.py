"""From a collection to the state displayed on the server page. Everything is fictional."""

import json
from datetime import timedelta

import pytest
from django.utils import timezone

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.commands import limited
from catalog.kernel import PACKAGES
from catalog.models import Component
from catalog.origins import APT_SOURCES, RPM_VENDORS, apt_command
from collect.models import Installation
from inventory.models import Server
from jobs.models import Job
from lifecycle import automatic
from lifecycle.models import Cycle, Import, ManualDate, Product, ProductMatch
from lifecycle.rules import address_of
from lifecycle.services import states, waiting
from lifecycle.state import State

from .test_catalog import system
from .test_collect import component, dpkg, run  # noqa: F401
from .test_origins import FILES, HOSTILE, MAIN, VENDOR, table

TODAY = timezone.now().date()
SOON, LATER = TODAY + timedelta(days=30), TODAY + timedelta(days=900)
PAST = TODAY - timedelta(days=100)
DEBIAN = {"type": "command", "target": "debian-version", "pattern": r"\d+"}


def product(name, label, *cycles, days=0, **labels):
    """`cycles`: (name, date) or (name, date, date of the standard support)."""
    moment = timezone.now() - timedelta(days=days)
    Import(succeeded_at=moment, generated_at=moment).save()
    created = Product.objects.create(
        name=name, label=label, confirmed_at=moment, published_at=moment, labels=labels
    )
    for cycle, day, *standard in cycles:
        dates = {"is_eol": bool(day and day <= TODAY), "eol_date": day}
        if standard:
            dates |= {"is_eoas": standard[0] <= TODAY, "eoas_date": standard[0]}
        Cycle.objects.create(product=created, name=cycle, **dates)
    return created


def follow(name, chosen, *targets, **fields):
    created = component(name, *targets)
    ProductMatch.objects.create(component=created, product=chosen, **fields)
    return created


@pytest.fixture
def debian(db):
    labels = {"eoas": "Debian Security Support", "eol": "Debian LTS", "eoes": "ELTS"}
    chosen = product("debian", "Debian", ("12", LATER, PAST), **labels)
    return follow("debian", chosen, DEBIAN)


def replies(names, policy, **versions):
    found = dpkg(**versions) | {limited(DEBIAN["target"]): (0, b"12\n")}
    return found | {
        limited(APT_SOURCES): (0, FILES.encode()),
        limited(apt_command([*names, *PACKAGES])): (0, policy.encode()),
    }


def by_component():
    rows = list(Installation.objects.filter(ended_at=None).select_related("component"))
    return dict(zip([row.component.name for row in rows], states(rows), strict=True))


def test_from_the_collection_to_the_page(run, debian):  # noqa: F811
    old = product("tool", "Tool", ("1.2", PAST))
    follow("tool", old, "tool")
    follow("vendor-tool", old, "vendor-tool")
    follow("manual-tool", old, "manual-tool")
    names = ["tool", "vendor-tool", "manual-tool"]
    policy = (
        table("tool", "1.2-1", ("1.2-1", MAIN))
        + table("vendor-tool", "1.2-1", ("1.2-1", VENDOR))
        + table("manual-tool", "1.2-1", ("1.2-1",))
    ).replace("trixie", "bookworm")
    answers = replies(names, policy, tool="1.2-1", vendor_tool="1.2-1", manual_tool="1.2-1")
    answers[limited(APT_SOURCES)] = (0, FILES.replace("trixie", "bookworm").encode())
    assert run(answers).status == Job.Status.DONE

    providers = dict(Installation.objects.values_list("name", "provider"))
    assert providers["tool"] == "distribution" and providers["vendor-tool"] == "other"
    assert providers["manual-tool"] == ""
    found = by_component()
    assert found["debian"].state == State.SUPPORTED
    assert (found["tool"].state, found["tool"].follows) == (State.SUPPORTED, "Debian 12")
    assert found["vendor-tool"].state == State.ENDED
    assert found["manual-tool"].state == State.UNKNOWN

    page = run.page
    assert f"Debian Security Support ended on {PAST}." in page
    assert "follows Debian 12" in page
    assert "Dates of the product Debian" in page and "Dates of the product Tool" in page
    assert "Other repository: Vendor, Inc." in page and "Repository not determined" in page
    assert "another party may still maintain" in page


@pytest.mark.parametrize("status, text", [(1, b""), (127, b""), (0, b"garbage\n"), (0, b"\xff")])
def test_failure_of_apt_cache_keeps_the_versions(run, debian, status, text):  # noqa: F811
    follow("tool", product("tool", "Tool", ("1.2", PAST)), "tool")
    answers = replies(["tool"], "", tool="1.2-1")
    answers[limited(apt_command(["tool", *PACKAGES]))] = (status, text)
    assert run(answers).status == Job.Status.DONE
    assert Installation.objects.get(name="tool").provider == ""
    assert by_component()["tool"].state == State.UNKNOWN


def test_origin_is_updated_and_lost_with_the_lists(run, debian):  # noqa: F811
    follow("tool", product("tool", "Tool", ("1.2", PAST)), "tool")
    run(replies(["tool"], table("tool", "1.2-1", ("1.2-1", VENDOR)), tool="1.2-1"))
    assert by_component()["tool"].state == State.ENDED
    run(replies(["tool"], table("tool", "1.2-1", ("1.2-1",)), tool="1.2-1"))
    row = Installation.objects.get(name="tool")
    assert (row.provider, row.repository) == ("", "")


def test_hostile_detector_names_reach_the_server_as_arguments(run, debian):  # noqa: F811
    """Even if such names were saved without the form, the versions are read."""
    component("hostile", *[name for name in HOSTILE if len(name) < 200])
    component("tool", "tool")
    names = [*HOSTILE, "tool"]
    run(replies(names, table("tool", "1.2-1", ("1.2-1", VENDOR)), tool="1.2-1"))
    assert Installation.objects.get(component__name="tool").provider == "other"


def test_red_hat_family(run, db):  # noqa: F811
    component("openssl", "openssl")
    vendors = "openssl\t1:3.0.7-1.el9\tVendor\n".replace("1:", "")
    listed = b"openssl\t1\t3.0.7\t1.el9\topenssl-3.0.7-1.el9.src.rpm\n"
    answers = system("rocky", "rpm", listed)
    run(answers | {limited(RPM_VENDORS): (0, vendors.encode())})
    row = Installation.objects.get()
    assert (row.full_version, row.provider, row.repository) == ("1:3.0.7-1.el9", "other", "Vendor")


# States of a server


def install(server, target, version, origin="package", provider=""):
    now = timezone.now()
    return Installation.objects.create(
        server=server,
        component=target,
        origin=origin,
        name=target.name,
        version=version,
        full_version=version,
        provider=provider,
        first_seen=now,
        last_seen=now,
    )


@pytest.fixture
def server(db):
    return Server.objects.create(name="web-1", address="192.0.2.1")


@pytest.mark.parametrize(
    ("version", "day", "expected"),
    [
        ("1.2.3", LATER, State.SUPPORTED),
        ("1.2.3", SOON, State.ENDING),
        ("1.2.3", PAST, State.ENDED),
        ("1.2.3", None, State.UNKNOWN),
        ("1.20", LATER, State.UNKNOWN),
        ("latest", LATER, State.UNKNOWN),
    ],
)
def test_image_uses_the_dates_of_its_product(server, version, day, expected):
    install(server, follow("tool", product("tool", "Tool", ("1.2", day))), version, "docker")
    assert by_component()["tool"].state == expected


def test_state_follows_every_change(server):
    chosen = product("tool", "Tool", ("1.2", PAST), ("1.3", LATER))
    row = install(server, follow("tool", chosen), "1.2.3", "docker")
    assert by_component()["tool"].state == State.ENDED
    Installation.objects.filter(pk=row.pk).update(version="1.3.0")
    assert by_component()["tool"].state == State.SUPPORTED
    Cycle.objects.filter(name="1.3").update(eol_date=SOON)
    assert by_component()["tool"].state == State.ENDING
    Cycle.objects.all().delete()
    assert by_component()["tool"].state == State.UNKNOWN


def test_nothing_is_known_without_a_decision(server, debian):
    install(server, debian, "12", "command")
    install(server, component("tool"), "1.2", "docker")
    refused = component("refused")
    ProductMatch.objects.create(component=refused, product=None)
    install(server, refused, "1.2", "docker")
    found = by_component()
    assert found["tool"].state == found["refused"].state == State.UNKNOWN
    assert found["tool"].reason and found["refused"].reason


def test_distribution_package_without_a_known_system(server, debian):
    install(server, component("tool"), "1.2", provider="distribution")
    assert by_component()["tool"].state == State.UNKNOWN
    install(server, debian, "12", "command")
    assert by_component()["tool"].state == State.SUPPORTED
    ubuntu = follow("ubuntu", product("ubuntu", "Ubuntu", ("24.04", LATER)))
    install(server, ubuntu, "24.04", "command")
    assert by_component()["tool"].state == State.UNKNOWN


def test_ended_system_is_not_uncertain(server, debian):
    """Its version is read by a command, but nobody else maintains a system."""
    ProductMatch.objects.filter(component=debian).update(basis="eoas")
    install(server, debian, "12", "command")
    install(server, component("tool"), "1.2", provider="distribution")
    found = by_component()
    assert found["debian"].state == found["tool"].state == State.ENDED


def test_supported_expires_with_the_data(server, admin_client):
    install(server, follow("tool", product("tool", "Tool", ("1.2", LATER), days=31)), "1.2")
    assert by_component()["tool"].state == State.UNKNOWN
    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert "After 30 days, no version is displayed as supported." in page
    assert '">Supported</span>' not in page


def test_dates_imported_before_the_publication_was_kept_are_not_enough(server):
    install(server, follow("tool", product("tool", "Tool", ("1.2", LATER))), "1.2")
    Product.objects.update(published_at=None)
    assert by_component()["tool"].state == State.UNKNOWN


def test_text_of_the_site_and_of_the_server_is_escaped(server, admin_client):
    evil = "<script>x</script>"
    chosen = product("tool", evil, ("1.2", LATER, PAST), eoas=evil, eol=evil)
    row = install(server, follow("tool", chosen), "1.2", provider="other")
    Installation.objects.filter(pk=row.pk).update(repository=evil)
    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert "<script" not in page and page.count("&lt;script&gt;") >= 4


def test_number_of_queries_does_not_grow(server, debian, django_assert_max_num_queries):
    install(server, debian, "12", "command")
    for number in range(20):
        chosen = product(f"tool-{number}", "Tool", ("1.2", LATER))
        install(server, follow(f"tool-{number}", chosen), "1.2", provider="distribution")
    with django_assert_max_num_queries(6):
        by_component()


# Choice of the date


def test_choice_of_the_date(admin_client, debian, server):
    install(server, debian, "12", "command")
    url = f"/eol/components/{debian.pk}/"
    page = admin_client.get(url).content.decode()
    for text in ("Debian LTS", "Debian Security Support", f"{PAST} (ended)"):
        assert text in page
    data = {"decision": "product", "product": Product.objects.get().pk, "basis": "eoas"}
    assert admin_client.post(url, data).status_code == 302
    assert AuditEntry.objects.first().details == {"date": ["eol", "eoas"]}
    assert by_component()["debian"].state == State.ENDED
    page = admin_client.get("/eol/").content.decode()
    assert "Date that counts: End of the standard or active support" in page
    # Another product starts again from its main date.
    admin_client.post(url, {"decision": "none"})
    assert ProductMatch.objects.get().basis == "eol"


def test_date_that_the_product_does_not_publish_is_refused(admin_client, debian):
    tool = product("tool", "Tool", ("1.2", LATER), eol="Support")
    data = {"decision": "product", "product": tool.pk, "basis": "eoes"}
    page = admin_client.post(f"/eol/components/{debian.pk}/", data).content.decode()
    assert "No such date is published for Tool." in page
    assert ProductMatch.objects.get().product.name == "debian"


# Dates entered by a person


def test_the_end_of_amazon_linux_is_not_hidden(server):
    """A system, like the others: nobody else maintains it."""
    install(
        server, follow("amazon_linux", product("amazon-linux", "Amazon Linux", ("2", PAST))), "2"
    )
    assert by_component()["amazon_linux"].state == State.ENDED


def test_manual_date(admin_client, server):
    target = component("tool")
    install(server, target, "1.2.3")
    url = f"/eol/components/{target.pk}/"
    for day in (LATER, PAST):  # the second one replaces the first
        data = {"version": "1.2", "eol_date": str(day)}
        assert admin_client.post(url + "dates/new/", data)["Location"] == url
    entry = AuditEntry.objects.first()
    assert (entry.action, entry.object_name) == ("EOL date entered", "tool")
    assert entry.details == {"version": "1.2", "date": [str(LATER), str(PAST)]}
    # Entered for this very component: no doubt about who maintains it.
    assert by_component()["tool"].state == State.ENDED
    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert f"Dates entered by alice on {TODAY}" in page

    manual = ManualDate.objects.get()
    admin_client.post(f"/eol/dates/{manual.pk}/delete/")
    assert AuditEntry.objects.first().action == "EOL date removed"
    assert by_component()["tool"].state == State.UNKNOWN


def test_a_version_entered_by_a_person(admin_client, server):
    """With its start, its source, and before it is seen on a server."""
    target = component("tool")
    url = f"/eol/components/{target.pk}/dates/new/"
    data = {"version": "1.10", "release_date": str(PAST), "eol_date": str(LATER)}
    data["origin"] = "https://example.com/tool?a=1&b=<2>"
    assert admin_client.post(url, data).status_code == 302
    admin_client.post(url, {"version": "1.9", "origin": "javascript:alert(1)"})
    page = admin_client.get(f"/software/{target.pk}/").content.decode()
    assert "No collection found this component" in page and "Versions entered by a person" in page
    assert page.index(">1.10<") < page.index(">1.9<")
    assert 'href="https://example.com/tool?a=1&amp;b=&lt;2&gt;"' in page
    assert 'href="javascript' not in page and "javascript:alert(1)" in page
    install(server, target, "1.10.3", "docker")
    install(server, target, "1.9", "docker")
    rows = list(server.installations.select_related("component"))
    found = dict(zip([row.version for row in rows], states(rows), strict=True))
    assert found["1.10.3"].state == State.SUPPORTED
    assert found["1.10.3"].release_date == PAST
    # Without its end, nothing is invented, and a person still has something to decide.
    assert found["1.9"].state == State.UNKNOWN and "without its end" in found["1.9"].reason
    assert target.pk in waiting()
    cycles = admin_client.get(f"/software/{target.pk}/").context["cycles"]
    assert [(row["name"], row["versions"]) for row in cycles] == [
        ("1.10", ["1.10.3"]),
        ("1.9", ["1.9"]),
    ]
    # The form is filled with what is stored, and only what changes is logged.
    form = admin_client.get(url + "?version=1.10").context["form"]
    assert form.initial["origin"] == data["origin"]
    assert form.fields["version"].disabled
    # The version is the one that is changed, whatever is sent.
    admin_client.post(url + "?version=1.10", data | {"origin": "", "version": "2"})
    assert AuditEntry.objects.first().details == {
        "version": "1.10",
        "origin": [data["origin"], "none"],
    }


def test_each_change_of_a_version_is_logged(admin_client, db):
    target = component("tool")
    url = f"/eol/components/{target.pk}/dates/new/"
    data = {"version": "1", "release_date": str(PAST), "eol_date": str(LATER), "origin": "Contract"}
    dates = {"released": str(PAST), "date": str(LATER), "origin": "Contract"}
    admin_client.post(url, data)
    entered = {name: ["none", value] for name, value in dates.items()}
    assert AuditEntry.objects.first().details == {"version": "1"} | entered
    count, before = AuditEntry.objects.count(), ManualDate.objects.get().entered_at
    admin_client.post(url, data)
    assert AuditEntry.objects.count() == count
    assert ManualDate.objects.get().entered_at == before
    admin_client.post(f"/eol/dates/{ManualDate.objects.get().pk}/delete/")
    removed = {name: [value, "none"] for name, value in dates.items()}
    assert AuditEntry.objects.first().details == {"version": "1"} | removed


def test_a_source_named_none_is_kept(admin_client, db):
    target = component("tool")
    url = f"/eol/components/{target.pk}/dates/new/"
    admin_client.post(url, {"version": "1"})
    admin_client.post(url, {"version": "1", "origin": "none"})
    assert ManualDate.objects.get().origin == "none"


@pytest.mark.parametrize("page", ["dates/new/?version=%00", "?product=%00"])
def test_a_character_that_the_database_refuses(admin_client, db, page):
    assert admin_client.get(f"/eol/components/{component('tool').pk}/{page}").status_code == 200


def test_a_version_without_its_end_does_not_hide_the_product(admin_client, server):
    chosen = product("tool", "Tool", ("1.2", PAST))
    target = component("tool")
    install(server, target, "1.2.3", "docker")
    target.manual_dates.create(version="1.2", author="alice", entered_at=timezone.now())
    automatic.update()
    assert ProductMatch.objects.get(component=target).product == chosen
    assert by_component()["tool"].state == State.ENDED


def test_a_filter_does_not_hide_that_a_version_is_used(admin_client, server):
    target = component("tool")
    for version, day in (("1.1", PAST), ("1.2", LATER)):
        values = {"version": version, "eol_date": day, "entered_at": timezone.now()}
        target.manual_dates.create(author="alice", **values)
        install(server, target, f"{version}.5", "docker")
    page = admin_client.get(f"/dashboards/eol/?component={target.pk}&state=supported")
    cycles = {row["name"]: row["versions"] for row in page.context["cycles"]}
    assert cycles == {"1.2": ["1.2.5"], "1.1": ["1.1.5"]}


def test_the_age_of_the_data_without_any_installation(admin_client, db):
    target = follow("tool", product("tool", "Tool", ("1.2", LATER), days=8))
    page = admin_client.get(f"/software/{target.pk}/").content.decode()
    assert "No collection found this component" in page and "Cycles of the product Tool" in page
    assert 'class="warning"' in page


@pytest.mark.parametrize(
    ("text", "is_page"),
    [
        ("https://example.com/a", True),
        ("http://example.com", True),
        ("example.com", False),
        ("javascript:alert(1)", False),
        ("data:text/html,x", False),
        ("javascript://example.com/%0aalert(1)", False),
        ("ftp://example.com/a", False),
        ("https://", False),
        ("https://example.com/a b", False),
        ("https://[x", False),
        ("Contract 12", False),
        ("", False),
    ],
)
def test_only_a_page_is_a_link(text, is_page):
    assert address_of(text) == (text if is_page else "")


def test_confirmed_product_wins_over_a_manual_date(admin_client, server):
    target = follow("tool", product("tool", "Tool", ("1.2", PAST)))
    install(server, target, "1.2", "docker")
    values = {"version": "1.2", "eol_date": LATER, "entered_at": timezone.now()}
    target.manual_dates.create(author="alice", **values)
    assert by_component()["tool"].state == State.ENDED
    page = admin_client.get(f"/eol/components/{target.pk}/").content.decode()
    assert "not used while a product is chosen" in page
    page = admin_client.get(f"/software/{target.pk}/").content.decode()
    assert "Cycles of the product" in page and "entered by a person" not in page


@pytest.mark.parametrize(
    "data",
    [
        {"version": "", "eol_date": "2030-01-01"},
        {"version": "latest", "eol_date": "2030-01-01"},
        {"version": "1.2 <b>", "eol_date": "2030-01-01"},
        {"version": "1.2", "eol_date": "2030-01-01", "release_date": "2030-01-02"},
        {"version": "1.2", "origin": "x" * 301},
        {"version": "1.2", "origin": "https://bob:fictional@example.com/x"},
        {"version": "1.2", "eol_date": "soon"},
    ],
    ids=json.dumps,
)
def test_wrong_manual_date_is_refused(admin_client, data):
    target = component("tool")
    response = admin_client.post(f"/eol/components/{target.pk}/dates/new/", data)
    assert response.status_code == 200 and b"errorlist" in response.content
    assert not ManualDate.objects.exists()


def test_viewer_reads_the_states_only(client, make_user, server, debian):
    install(server, debian, "12", "command")
    client.force_login(make_user("reader", Role.VIEWER))
    assert b'">Supported</span>' in client.get(f"/servers/{server.pk}/").content
    assert Component.objects.exists()


def test_last_version_of_the_cycle(run, debian, admin_client):  # noqa: F811
    """That of the project, never that of the system, even for a package of the distribution."""
    follow("tool", product("tool", "Tool", ("1.2", LATER), ("1.3", LATER)), "tool")
    Cycle.objects.filter(name="1.2").update(latest="1.2.9", latest_date=PAST)
    Cycle.objects.filter(name="1.3").update(latest="1.3.4")
    Cycle.objects.filter(name="12").update(latest="12.11")
    policy = table("tool", "1.2-1", ("1.2-1", MAIN)).replace("trixie", "bookworm")
    answers = replies(["tool"], policy, tool="1.2-1")
    answers[limited(APT_SOURCES)] = (0, FILES.replace("trixie", "bookworm").encode())
    run(answers)
    found = by_component()
    assert found["tool"].follows == "Debian 12"
    assert (found["tool"].cycle, found["tool"].latest) == ("1.2", "1.2.9")
    assert found["debian"].latest == "12.11"
    assert found["tool"].latest_date == PAST
    assert found["tool"].latest_source.product == "Tool"
    page = " ".join(run.page.split())
    assert "Last version of Debian 12: 12.11" in page
    assert "Data of" in page.split("Last version of Tool")[1][:80]
    url = f"/eol/components/{Component.objects.get(name='tool').pk}/"
    assert "1.3.4" in admin_client.get(url).content.decode()
    assert "Last version of Tool 1.2: 1.2.9" in page and "1.3.4" not in page
    Cycle.objects.filter(name="1.2").update(latest="", latest_date=None)
    page = admin_client.get(f"/software/{Component.objects.get(name='tool').pk}/")
    assert "Last version of Tool 1.2: Not known" in " ".join(page.content.decode().split())
