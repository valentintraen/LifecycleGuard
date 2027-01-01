"""Decommissioned servers (INV-10): never contacted, counted nowhere, and nothing looks fixed."""

import re
from datetime import timedelta
from pathlib import Path

import pytest
from django.utils import timezone

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.forms import TrialForm
from catalog.models import Component
from collect import closing, scheduled
from collect.models import Installation, Pin, PinReading
from config import language
from dashboards import boards
from dashboards import services as dashboards
from exemptions.models import Exemption
from inventory import services
from inventory.models import ConnectionStatus, Server, SSHProfile, Tag
from jobs.models import Job
from jobs.services import enqueue, run_next
from lifecycle import services as lifecycle
from matching import choices
from matching.models import Decision
from notify.models import Known
from system import services as system

from .conftest import HOST_KEY
from .test_api import ask, make_token  # noqa: F401
from .test_cves import packages  # noqa: F401
from .test_dashboards import add, dates, fleet, install  # noqa: F401
from .test_notifications import hook, urgent  # noqa: F401

SECRET = "old-secret-1"
FILTER = "?decommissioned=yes"


def leave(admin, name=SECRET):
    server = Server.objects.get(name=name)
    assert services.decommission(admin, server.pk)
    server.refresh_from_db()
    return server


@pytest.fixture
def gone(packages, add, dates, admin):  # noqa: F811
    """A server that has everything that a page can display, then is decommissioned."""
    server = add(SECRET, {"tool": "1.5", "only-there": "7.1"}, address="192.0.2.99")
    server.pending_host_key = f"{HOST_KEY.get_name()} {HOST_KEY.get_base64()}"
    server.save()
    now = timezone.now()
    names = {"origin": "package", "provider": "distribution"}
    install(server, "other", "1.0-1", **names, source_package="other", source_version="1.0-1")
    Installation.objects.filter(server=server).update(first_seen=now - timedelta(hours=1))
    PinReading.objects.create(server=server, state="read", read_at=now, checked_at=now)
    values = {"file": "/etc/apt/preferences", "pin": "version 1.0*", "priority": 1001}
    Pin.objects.create(server=server, package="secret-package", **values)
    return leave(admin)


LISTS = {
    "/software/": "only-there",
    "/cves/": SECRET,
    "/calendar/?ended=yes": "",
    "/dashboards/eol/": SECRET,
    "/dashboards/places/": SECRET,
    "/dashboards/pins/": SECRET,
    "/changes/": SECRET,
}


def test_the_lists_only_have_it_when_it_is_asked_for(gone, admin_client):
    for url, text in LISTS.items():
        page = admin_client.get(url).content.decode()
        # The choices of a filter have every server, with its state.
        shown = re.sub(r"<select.*?</select>", "", page, flags=re.DOTALL)
        assert SECRET not in shown and "secret-package" not in shown, url
        assert "Decommissioned servers, not in this list: 1." in page, url
        filtered = admin_client.get(url + ("&" if "?" in url else "?") + FILTER[1:])
        shown = re.sub(r"<select.*?</select>", "", filtered.content.decode(), flags=re.DOTALL)
        assert text in shown and "Decommissioned servers, not in" not in shown, url
        if text == SECRET:
            assert "Decommissioned on" in shown and "by alice" in shown, url
            assert ">web-1<" not in shown, url


def test_the_list_of_the_servers(gone, admin_client):
    for url in ("/servers/", "/servers/manage/"):
        response = admin_client.get(url)
        if response.status_code == 404:
            continue
        assert SECRET not in response.content.decode()
        page = admin_client.get(f"{url}?status=decommissioned").content.decode()
        assert SECRET in page and "web-1" not in page and "by alice" in page
        assert 'name="server"' not in page  # it cannot be selected


def test_the_home_page_does_not_count_it(gone, admin_client):
    page = admin_client.get("/")
    assert page.context["servers"] == Server.objects.count() - 1
    assert page.context["decommissioned"] == 1
    text = page.content.decode()
    assert SECRET not in text and "only-there" not in text and "Host keys to approve" not in text
    services.return_to_service(gone.decommissioned_by, gone.pk)
    assert admin_client.get("/").context["servers"] == Server.objects.count()


def test_its_own_pages_still_answer(gone, admin_client):
    row = gone.installations.get(component__name="other")
    for url in (
        f"/servers/{gone.pk}/",
        f"/dashboards/server/?server={gone.pk}",
        f"/dashboards/history/?server={gone.pk}",
        f"/dashboards/pins/?server={gone.pk}",
        f"/installations/{row.pk}/cves/",
    ):
        page = admin_client.get(url)
        assert page.status_code == 200, url
        text = page.content.decode()
        assert "Decommissioned on" in text and "by alice" in text, url
    text = admin_client.get(f"/servers/{gone.pk}/").content.decode()
    assert "Collect now" not in text and "Test connection" not in text
    assert "The fingerprints match" not in text and "Return to service" in text


# Nothing looks fixed


def test_a_cve_says_that_it_is_still_there(gone, admin_client):
    before = Installation.objects.filter(ended_at=None).count()
    page = admin_client.get("/cves/CVE-2026-0002/")
    assert page.context["concerned"] == 2
    assert [server.name for server in page.context["decommissioned"]] == [SECRET]
    assert "It is not fixed there" in page.content.decode()
    assert Installation.objects.filter(ended_at=None).count() == before


def test_a_component_that_is_only_there(gone, admin_client):
    pk = Component.objects.get(name="only-there").pk
    text = admin_client.get(f"/software/{pk}/").content.decode()
    assert "No collection found this component" not in text
    assert "No server in service is known to have this component." in text and SECRET in text


def test_the_api_tells_it(gone, ask):  # noqa: F811
    names = {row["name"]: row for row in ask("servers/")["results"]}
    assert SECRET not in names and names["web-1"]["is_decommissioned"] is False
    [row] = ask("servers/?status=decommissioned")["results"]
    assert row["name"] == SECRET and row["is_decommissioned"] is True
    assert row["decommissioned_at"] and row["decommissioned_by"] == "alice"

    found = ask("cves/CVE-2026-0002/")
    assert SECRET not in str(found) and found["decommissioned_servers"] == 1
    found = ask(f"cves/CVE-2026-0002/{FILTER}")
    assert {row["server"] for row in found["results"]} == {SECRET}

    assert ask("software/?q=only-there")["count"] == 0
    assert ask("software/?q=only-there")["decommissioned_servers"] == 1
    assert ask("software/?q=only-there&decommissioned=yes")["count"] == 1
    pk = Component.objects.get(name="only-there").pk
    found = ask(f"software/{pk}/servers/")
    assert found["count"] == 0 and found["decommissioned_servers"] == 1
    assert ask(f"software/{pk}/servers/{FILTER}")["count"] == 1
    assert ask("cves/CVE-2026-0002/?decommissioned=no", status=400)


def test_the_files_say_it(gone, admin_client):
    def content(address):
        response = admin_client.post(address, {"format": "csv"})
        assert response.status_code == 200, address
        return b"".join(response.streaming_content).decode()

    for table in ("software", "cves", "places", "pins", "changes", "servers"):
        text = content(f"/dashboards/export/{table}/")
        assert SECRET not in text, table
    for table in ("cves", "places", "pins", "changes"):
        text = content(f"/dashboards/export/{table}/{FILTER}")
        assert f"{SECRET} (decommissioned on " in text and "by alice" in text, table
    assert "decommissioned on" in content("/dashboards/export/servers/?status=decommissioned")


# Never contacted


def test_nothing_contacts_it(gone, admin, admin_client, monkeypatch, ask, make_token):  # noqa: F811
    monkeypatch.setattr("inventory.ssh.connect", lambda *_: pytest.fail("contacted"))
    monkeypatch.setattr("inventory.ssh.check", lambda *_: pytest.fail("contacted"))
    with pytest.raises(services.NotInService):
        services.test_connection(admin, gone)
    assert gone not in scheduled.servers(type("All", (), {"is_limited": False}))
    enqueue(admin, Job.Type.COLLECT, [gone])
    for url, data in (
        (f"/servers/{gone.pk}/test/", {}),
        (f"/servers/{gone.pk}/collect/", {}),
        ("/servers/collect/", {"server": gone.pk}),
        ("/servers/collect/?status=decommissioned", {"action": "all"}),
    ):
        assert admin_client.post(url, data).status_code == 302, url
    failed = Job.objects.create(type="collect", server=gone, status="failed")
    admin_client.post(f"/jobs/{failed.pk}/restart/")
    secret = make_token(role=Role.MANAGER)
    answer = ask("collections/", 202, secret, "post", data=f'{{"servers": [{gone.pk}]}}',
                 content_type="application/json")  # fmt: skip
    assert "It is decommissioned: it is not contacted." in str(answer)
    assert not Job.objects.filter(server=gone, status__in=Job.ACTIVE).exists()


def test_a_collection_already_queued_does_not_contact_it(gone, admin, monkeypatch):
    services.return_to_service(admin, gone.pk)
    enqueue(admin, Job.Type.COLLECT, [Server.objects.get(pk=gone.pk)])
    leave(admin)
    monkeypatch.setattr("inventory.ssh.connect", lambda *_: pytest.fail("contacted"))
    run_next()
    job = Job.objects.filter(server=gone).latest("pk")
    assert job.status == "failed" and "decommissioned" in job.message


def test_the_result_of_a_collection_that_was_running_is_dropped(gone, admin):
    services.return_to_service(admin, gone.pk)
    running = Server.objects.get(pk=gone.pk)

    def attempt(target):
        leave(admin)
        return ConnectionStatus.OK, running.pending_host_key

    saved = []
    assert services.contact(admin, running, attempt, lambda _: saved.append(1)) is None
    assert not saved


def test_its_form_only_saves(gone, admin_client):
    data = {"name": SECRET, "address": "192.0.2.99", "port": 22, "notes": "Kept", "action": "x"}
    assert admin_client.post(f"/servers/{gone.pk}/edit/", data).status_code == 302
    gone.refresh_from_db()
    assert gone.notes == "Kept" and gone.decommissioned_at
    admin_client.post(f"/servers/{gone.pk}/edit/", data | {"action": "collect"})
    assert not Job.objects.filter(server=gone, status="queued").exists()


# What was decided and told


def test_its_history_is_only_read(gone, admin_client):
    row = gone.installations.get(component__name="other")
    page = admin_client.get(f"/installations/{row.pk}/cves/").content.decode()
    assert "CVE-2026-0002" in page and 'form="mark"' not in page
    page = admin_client.get(f"/installations/{row.pk}/not-concerned/?cve=CVE-2026-0002")
    assert "This server is decommissioned" in page.content.decode()
    page = admin_client.get(f"/installations/{row.pk}/close/")
    assert "It cannot be closed by hand" in page.content.decode()
    data = {"reason": "Nothing"}
    admin_client.post(f"/installations/{row.pk}/close/", data)
    row.refresh_from_db()
    assert row.ended_at is None and not Exemption.objects.exists()


def test_nothing_is_told_twice_after_its_return(packages, hook, admin):  # noqa: F811
    urgent(packages[1], 9)
    hook.choose("cve")
    hook.look()
    known = {row.key: row.servers for row in Known.objects.all()}
    server = leave(admin, "web-1")
    assert hook.look() == []
    assert {row.key: row.servers for row in Known.objects.all()} == known
    services.return_to_service(admin, server.pk)
    assert hook.look() == []


def test_a_new_cve_does_not_name_it(packages, hook, admin):  # noqa: F811
    hook.choose("cve")
    leave(admin, "web-1")
    urgent(packages[1], 9)
    [(_, text)] = hook.look()
    assert "web-2" in text and "web-1" not in text


# Who and when


def test_only_an_admin_after_a_confirmation(add, admin_client, admin):  # noqa: F811
    server = add("web-1", {}, is_suspended=True)
    url = f"/servers/{server.pk}/decommission/"
    assert "Its CVEs are not fixed" in admin_client.get(url).content.decode()
    server.refresh_from_db()
    assert server.decommissioned_at is None
    admin_client.post(url), admin_client.post(url)
    server.refresh_from_db()
    assert server.decommissioned_by == admin and server.is_suspended
    url = f"/servers/{server.pk}/return/"
    assert "stays suspended" in admin_client.get(url).content.decode()
    admin_client.post(url), admin_client.post(url)
    server.refresh_from_db()
    assert server.decommissioned_at is server.decommissioned_by is None and server.is_suspended
    actions = list(AuditEntry.objects.order_by("pk").values_list("action", flat=True))
    assert actions[1:] == ["server decommissioned", "server returned to service"]


def test_the_name_of_its_author_outlives_the_account(gone, admin, admin_client, client, make_user):
    admin.delete()
    client.force_login(make_user("bob", Role.ADMIN))
    assert "by alice" in client.get(f"/servers/{gone.pk}/").content.decode()
    page = client.get("/users/deleted/")
    assert "alice" in page.content.decode()


@pytest.mark.tag_rights
def test_the_rights_by_tag_do_not_change(gone, make_user, client):
    tag = Tag.objects.create(name="Web")
    tag.servers.set(Server.objects.filter(name="web-1"))
    user = make_user("carol", Role.VIEWER)
    user.tags.set([tag])
    client.force_login(user)
    for url in [*LISTS, "/servers/?status=decommissioned", "/cves/CVE-2026-0002/", "/"]:
        for query in ("", "&" + FILTER[1:]):
            text = client.get(url + (query if "?" in url else query.replace("&", "?")))
            assert SECRET not in text.content.decode(), url
            assert "not in this list: 1" not in text.content.decode(), url
    assert client.get(f"/servers/{gone.pk}/").status_code == 404


@pytest.mark.parametrize("name", ["fr", "es"])
def test_the_text_of_the_files_is_translated(gone, name):
    with language.translation.override(name):
        text = language.tr(gone.decommissioned_text)
    assert "decommissioned" not in text and "alice" in text


# Queries


# {file: number of the queries on servers or installations}: each one was read for this rule.
# A new one must say which servers it wants, with `in_service` or keys, then be counted here.
def test_what_was_never_compared_there_is_not_an_absence(gone, admin_client, ask):  # noqa: F811
    """No server has this CVE, but nothing says that the decommissioned one does not."""
    page = admin_client.get("/cves/CVE-2020-9999/").content.decode()
    assert "1 other where this CVE cannot be excluded" in page
    answer = ask("cves/CVE-2020-9999/")
    assert answer["decommissioned_servers"] == 0
    assert answer["decommissioned_undetermined_servers"] == 1


def test_a_component_that_could_not_be_determined_there(gone, admin_client, ask):  # noqa: F811
    component = Component.objects.create(name="unsure-tool")
    Job.objects.create(
        type="collect",
        status="done",
        server=gone,
        finished_at=timezone.now(),
        unknown=[{"component": "unsure-tool", "reason": "x"}],
    )
    page = admin_client.get(f"/software/{component.pk}/").content.decode()
    assert "Decommissioned servers where it is not known: 1" in page
    assert "No collection found this component" not in page
    answer = ask(f"software/{component.pk}/servers/")
    assert answer["decommissioned_undetermined_servers"] == 1
    rows = ask(f"software/{component.pk}/servers/{FILTER}")["undetermined"]
    assert rows[0]["is_decommissioned"] and rows[0]["decommissioned_by"]


# Each protection, one by one: without it, one of these tests fails.


def test_no_key_of_it_waits_for_an_approval(gone, admin, admin_client, hook):  # noqa: F811
    assert not services.approve_host_key(admin, gone.pk, gone.pending_fingerprint)
    assert SECRET not in admin_client.get("/servers/host-keys/").content.decode()
    hook.add("waiting")
    assert SECRET not in str(hook.look())
    services.return_to_service(admin, gone.pk)
    assert SECRET in admin_client.get("/servers/host-keys/").content.decode()
    assert SECRET in str(hook.look())


def test_its_changes_are_not_told(gone, admin, hook):  # noqa: F811
    early = timezone.now() - timedelta(hours=2)
    hook.add("installed", looked_at=early)
    assert hook.look() == []
    services.return_to_service(admin, gone.pk)
    assert SECRET in str(hook.look())


def test_the_numbers_of_the_administration(gone, admin, admin_client):
    tag = Tag.objects.create(name="Old")
    gone.tags.add(tag, through_defaults={"by_person": True})
    profile = SSHProfile.objects.create(name="Old", username="x")
    Server.objects.filter(pk=gone.pk).update(profile=profile, is_suspended=True)
    assert admin_client.get("/tags/").context["tags"].get(pk=tag.pk).server_count == 0
    row = admin_client.get("/ssh-profiles/").context["profiles"].get(pk=profile.pk)
    assert (row.server_count, row.decommissioned_count) == (0, 1)
    assert admin_client.get("/cves/CVE-2026-0002/").context["suspended"] == 0
    assert dashboards.selection(tag) == [] and dashboards.selection(tag, True) == [gone.pk]
    [gained] = services.preview(tag, "old-secret.*")[:1]
    assert "decommissioned on" in gained[0]


def test_nobody_has_to_choose_a_product_for_it(gone):
    pk = Component.objects.get(name="only-there").pk
    assert pk not in lifecycle.waiting() and pk not in choices.waiting()
    services.return_to_service(gone.decommissioned_by, gone.pk)
    assert pk in lifecycle.waiting()


def test_a_product_of_the_nvd_is_only_asked_for_a_server_in_service(add, admin):  # noqa: F811
    add(SECRET, {"to-choose": "1.0"})
    component = Component.objects.get(name="to-choose")
    Installation.objects.filter(component=component).update(provider="", origin="command")
    wrong = Decision.objects.create(
        component=component, detectors="former", decided_at=timezone.now()
    )
    assert component.pk in choices.waiting(), wrong
    leave(admin)
    assert component.pk not in choices.waiting()


def test_its_versions_are_not_proposed(gone, admin_client):
    pk = Component.objects.get(name="only-there").pk
    assert "=7.1" not in admin_client.get(f"/cves/?component={pk}").content.decode()


def test_nothing_is_tried_nor_closed_on_it(gone, admin):
    assert gone not in TrialForm().fields["server"].queryset
    row = gone.installations.get(component__name="only-there")
    unknown = [{"component": "only-there", "reason": "x"}]
    values = {"type": "collect", "status": "done", "started_at": timezone.now()}
    Job.objects.create(server=gone, unknown=unknown, finished_at=timezone.now(), **values)
    assert not closing.close(admin, row.pk, "gone")
    services.return_to_service(admin, gone.pk)
    assert closing.close(admin, row.pk, "gone")


def test_the_pins_and_the_state_of_the_system(gone):
    everything = PinReading.objects.count()
    assert boards.readings_of(None).count() == everything - 1
    numbers = boards.pin_readings(timezone.now())
    never = numbers["never"]
    PinReading.objects.filter(server=gone).delete()
    assert boards.pin_readings(timezone.now())["never"] == never  # it was never read either
    Job.objects.create(
        type="collect", status="failed", server=gone, finished_at=timezone.now(), message="x"
    )
    assert "last collection failed" not in str(system._collections().details)
    Server.objects.exclude(pk=gone.pk).delete()
    assert system._collections().label == "No server"
    services.return_to_service(gone.decommissioned_by, gone.pk)
    assert "last collection failed" in str(system._collections().details)


METHODS = "all|filter|exclude|select_related|values_list|count|exists|order_by"
QUERY = re.compile(
    r"\b(?:Server|Installation|PinReading|Pin)\.objects\b|\bFleet\("
    # Through a relation, from a tag, a component or a profile.
    rf"|\.(?:installations|servers)\.(?:{METHODS})\b|\b(?:installations|servers)__"
    r"|\b(?:Count|values|values_list)\(\"servers\""
)
REVIEWED = {
    "api/content.py": 3,
    "api/search.py": 7,
    "api/views.py": 4,
    "catalog/forms.py": 1,
    "collect/closing.py": 3,
    "collect/scheduled.py": 1,
    "collect/services.py": 10,
    "collect/trial.py": 1,
    "collect/views.py": 5,
    "dashboards/advice.py": 1,
    "dashboards/boards.py": 8,
    "dashboards/export.py": 1,
    "dashboards/fleet.py": 2,
    "dashboards/forms.py": 2,
    "dashboards/services.py": 15,
    "dashboards/tables.py": 11,
    "dashboards/views.py": 10,
    "discovery/services.py": 4,
    "discovery/views.py": 1,
    "exemptions/services.py": 4,
    "exemptions/views.py": 1,
    "inventory/forms.py": 3,
    "inventory/search.py": 1,
    "inventory/services.py": 10,
    "inventory/views.py": 11,
    "jobs/services.py": 1,
    "lifecycle/services.py": 2,
    "notify/watch.py": 7,
    "privacy/export.py": 1,
    "privacy/services.py": 2,
    "system/services.py": 2,
}
SKIPPED = {"tests", ".venv", "migrations", "demo"}


def test_every_query_was_reviewed_for_this_rule():
    root, found = Path(__file__).parent.parent, {}
    for path in root.rglob("*.py"):
        name = path.relative_to(root)
        if not SKIPPED & set(name.parts):
            if number := len(QUERY.findall(path.read_text())):
                found[str(name)] = number
    assert found == REVIEWED
