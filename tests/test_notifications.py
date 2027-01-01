"""What the notifications tell: only what is new, once, and never less than what is known."""

from datetime import UTC, datetime, time, timedelta

import pytest
from django.urls import resolve
from django.utils import timezone

from audit.models import AuditEntry
from catalog.detection import Detection, Found, State
from catalog.models import Component
from collect import services as collect
from collect.models import Installation
from dashboards.fleet import Fleet
from inventory.models import ConnectionStatus, Server, Tag
from jobs.models import Job
from jobs.services import Interrupted, run_next
from lifecycle.models import Cycle, Import
from notify import events, rules, services, watch
from notify.events import Item
from notify.forms import NotificationForm
from notify.models import Contact, Delivery, Known, Notification, Watch
from nvd.models import Vulnerability
from scores.models import Epss
from vulns.models import CheckedPackage

from .test_cves import packages  # noqa: F401
from .test_dashboards import add, dates, install  # noqa: F401

# Rules


def item(key="a", servers=None, level=0, **fields):
    return Item(
        key, f"text of {key}", None if servers is None else frozenset(servers), level, **fields
    )


@pytest.mark.parametrize(
    ("known", "allowed", "expected"),
    [
        ({}, None, {1, 2}),  # new
        ({"a": ({1, 2}, 1)}, None, None),  # already told
        ({"a": ({1}, 1)}, None, {2}),  # one more server
        ({"a": ({1, 2, 3}, 1)}, None, None),  # one less
        ({"a": ({1, 2}, 0)}, None, {1, 2}),  # it became urgent
        ({"a": ({1, 2}, 2)}, None, None),  # less urgent
        ({}, {2, 9}, {2}),
        ({}, {9}, None),
        ({}, set(), None),  # every tag was deleted
    ],
)
def test_what_is_new(known, allowed, expected):
    known = {key: (frozenset(servers), level) for key, (servers, level) in known.items()}
    found = events.select([item(servers={1, 2}, level=1)], known, allowed)
    assert [set(servers) for _, servers in found.lines] == ([expected] if expected else [])
    # The next look finds nothing.
    assert not events.select([item(servers={1, 2}, level=1)], known | found.known, allowed).lines


def test_what_concerns_no_server_ignores_the_tags():
    found = events.select([item()], {}, frozenset())
    assert len(found.lines) == 1
    assert not events.select([item()], found.known, frozenset()).lines


@pytest.mark.parametrize(
    ("priority", "is_exploited", "expected"),
    [(1, False, 1), (2, False, 2), (3, False, 3), (4, False, 4), (None, False, 4), (4, True, 1)],
)
def test_thresholds(priority, is_exploited, expected):
    """`expected`: the first threshold that tells it."""
    one = item(priority=priority, is_exploited=is_exploited, component=7)
    assert [events.is_told(one, number) for number in events.THRESHOLDS] == [
        number >= expected for number in events.THRESHOLDS
    ]
    assert not events.is_told(one, 4, {7})


def message(event, lines, names=None, **fields):
    [found] = events.messages(event, "all", lines, names or {}, **fields)
    return found.title, found.text, found.count


def test_the_text_of_a_message():
    names = {number: f"web-{number}" for number in range(1, 9)} | {9: "<!channel>"}
    lines = [(item(str(number)), frozenset()) for number in range(40)]
    title, text, count = message("cve", lines, names)
    assert title == "LifecycleGuard: 40 new CVEs" and count == 40
    assert len(text.splitlines()) == 31 and text.endswith("… and 10 others: see the application.")
    # The same thing on several servers is one line.
    lines = [(item(), frozenset([number])) for number in range(1, 8)]
    title, text, count = message("cve", lines, names)
    assert title == "LifecycleGuard: 1 new CVE" and count == 1
    assert text == "- text of a (web-1, web-2, web-3, web-4, web-5 and 2 others)"
    assert "<" not in message("cve", [(item(), frozenset([9]))], names)[1]


def cve_lines(*rows):
    """(CVE, software, servers)"""
    return [
        (
            item(f"{cve} {name}", component=len(name), subject=name, cve=cve, servers=servers),
            frozenset(servers),
        )
        for cve, name, servers in rows
    ]


LINES = cve_lines(
    ("CVE-2026-0001", "nginx", {1, 2}),
    ("CVE-2026-0002", "nginx", {1}),
    ("CVE-2026-0001", "angie-x", {3}),
)


def test_one_message_for_each_software():
    first, second = events.messages("cve", "software", LINES, {})
    assert first.title == "LifecycleGuard: nginx, 2 new CVEs on 2 servers"
    assert first.path == "/cves/?component=5" and first.count == 2
    assert second.title == "LifecycleGuard: angie-x, 1 new CVE on 1 server"
    assert "nginx" not in second.text
    # Only a tag that is the only one filters the page.
    assert events.messages("cve", "software", LINES, {}, tag=4)[0].path.endswith("=5&tag=4")
    assert events.messages("cve", "all", LINES, {}, tag=4)[0].path == "/cves/?tag=4"


def test_one_message_for_each_cve():
    first, second = events.messages("cve", "cve", LINES, {}, tag=4)
    assert first.title == "LifecycleGuard: CVE-2026-0001 on 3 servers"
    assert first.path == "/cves/CVE-2026-0001/" and "angie-x" in first.text
    assert second.title == "LifecycleGuard: CVE-2026-0002 on 1 server"


def test_too_many_messages_become_one():
    lines = cve_lines(*((f"CVE-2026-{number:04}", "nginx", {1}) for number in range(50)))
    found = events.messages("cve", "cve", lines, {}, "mine {{ subject }}")
    assert len(found) == events.MAX_GROUPS and sum(row.count for row in found) == 50
    assert found[0].title == "mine CVE-2026-0000"
    assert found[-1].title == "LifecycleGuard: 31 new CVEs" and found[-1].path == "/cves/"


def test_the_title_and_the_text_of_a_person():
    title, text = "{{ subject }}/{{count}}: {{ what }}\n!", "Hello\n{{ list }}\n{{ servers }}"
    [found] = events.messages("cve", "software", LINES[:1], {}, title, text)
    assert found.title == "nginx/1: 1 new CVE !"
    assert found.text.startswith("Hello\n- text of") and found.text.endswith("\n2 servers")
    # What comes from a server never becomes a variable, nor a mention.
    lines = cve_lines(("CVE-2026-0001", "<!all> {{ count }}", {1}))
    [found] = events.messages("cve", "software", lines, {}, "{{ subject }}")
    assert found.title == "‹!all› {{ count }}"
    assert len(events.messages("cve", "all", LINES, {}, "x" * 200 + "{{ what }}")[0].title) == 200


@pytest.mark.parametrize("event", events.TEMPLATES)
def test_the_address_of_each_message_exists(event):
    template = events.TEMPLATES[event]
    paths = [template.path, template.own_path or "/"]
    assert all(resolve(path.partition("?")[0]) for path in paths)
    for grouping in template.groupings:
        found = events.example(event, grouping)
        assert found.title and found.text and resolve(found.path.partition("?")[0])


UTC_DAY = datetime(2026, 12, 28, 12, 0, tzinfo=UTC)  # a Monday


@pytest.mark.parametrize(
    ("frequency", "at", "weekday", "zone", "expected"),
    [
        ("now", 8, 0, "UTC", None),
        ("hour", 8, 0, "UTC", "2026-12-28 13:00"),
        ("day", 13, 0, "UTC", "2026-12-28 13:00"),
        ("day", 12, 0, "UTC", "2026-12-29 12:00"),
        ("day", 8, 0, "Europe/Paris", "2026-12-29 07:00"),
        ("week", 13, 0, "UTC", "2026-12-28 13:00"),
        ("week", 12, 0, "UTC", "2027-01-04 12:00"),
        ("week", 8, 6, "UTC", "2027-01-03 08:00"),
    ],
)
def test_the_next_time(frequency, at, weekday, zone, expected):
    found = rules.next_time(UTC_DAY, frequency, time(at), weekday, zone)
    assert (found and f"{found:%Y-%m-%d %H:%M}") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://guard.example.com", "https://guard.example.com"),
        (" https://Guard.example.com:8443/ ", "https://guard.example.com:8443"),
        ("http://guard.example.com", None),
        ("https://guard.example.com/path", None),
        ("https://guard.example.com/?a=b", None),
        ("https://bob@guard.example.com", None),
        ("javascript:alert(1)", None),
    ],
)
def test_the_address_of_the_links(text, expected):
    if expected:
        assert rules.parse_site(text) == expected
    else:
        with pytest.raises(ValueError):
            rules.parse_site(text)


# Events


@pytest.fixture
def hook(db):
    """A contact point whose notifications recorded what exists. look() returns the new messages."""

    class Hook:
        def __init__(self):
            self.contact = Contact.objects.create(name="Chat", place="chat.example.com")

        def add(self, *templates, **fields):
            for name in templates:
                self.contact.notifications.get_or_create(
                    name=name, template=name, defaults={"looked_at": timezone.now()} | fields
                )
            return self.contact.notifications.all()

        def choose(self, *templates, **fields):
            tags, rows = fields.pop("tags", None), self.add(*templates)
            watch.record_present([row.pk for row in rows])

            def save():
                rows.update(**fields)
                for row in rows if tags is not None else ():
                    row.tags.set(tags)

            watch.change(rows, save)
            assert self.look() == []

        def look(self):
            before = set(Delivery.objects.values_list("pk", flat=True))
            watch.run(Job.objects.create(type="notify", status="running"))
            Job.objects.filter(type="notify").delete()
            return [
                (row.event, row.text)
                for row in Delivery.objects.exclude(pk__in=before).order_by("pk")
            ]

    return Hook()


def test_a_cve_is_told_once(packages, hook):  # noqa: F811
    hook.choose("cve")
    opened = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    packages[1].findings.create(cve="CVE-2026-0009", **opened)
    assert hook.look() == []  # not scored: below the threshold
    Epss.objects.create(cve="CVE-2026-0009", score=0.2, percentile=0.99)  # it arrives late
    [(event, text)] = hook.look()
    assert event == "cve"
    assert text == "- CVE-2026-0009 P1 urgent: other 1.0-1, without a fix (web-1, web-2)"
    assert hook.look() == []
    # An update that keeps it is nothing new. A server that gets it later is.
    row = Installation.objects.filter(server__name="web-1", component__name="other")
    row.update(first_seen=timezone.now())
    assert hook.look() == []
    server = Server.objects.create(name="web-9", address="192.0.2.9", release="debian:trixie")
    old = row.get()
    old.pk, old.server = None, server
    old.save()
    [(_, text)] = hook.look()
    assert "CVE-2026-0009" in text and "(web-9)" in text and "web-1" not in text


def test_a_cve_that_comes_back_is_told_again(packages, hook):  # noqa: F811
    urgent(packages[1], 9)
    hook.choose("cve")
    finding = packages[1].findings.get(cve="CVE-2026-0009")
    finding.closed_at = timezone.now()
    finding.save()
    # A failed collection, or a version that is not compared yet, does not say that it is fixed.
    jobs = Job.objects.filter(type="collect")
    old = timezone.now() - timedelta(days=5)
    jobs.filter(server__name="web-1").update(started_at=old)
    assert hook.look() == []
    assert Known.objects.get(key__endswith="0009").servers == [Server.objects.get(name="web-1").pk]
    finding.pk, finding.closed_at = None, None
    finding.save()
    [(_, text)] = hook.look()
    assert "CVE-2026-0009" in text and "(web-2)" in text


def test_a_cve_not_compared_is_not_fixed(packages, hook):  # noqa: F811
    urgent(packages[1], 9)
    hook.choose("cve")
    CheckedPackage.objects.filter(pk=packages[1].pk).update(version="0")
    assert hook.look() == []
    CheckedPackage.objects.filter(pk=packages[1].pk).update(version="1.0-1")
    assert hook.look() == []


@pytest.mark.parametrize("is_in_the_nvd", [True, False])
def test_a_cve_that_comes_back_is_told_again(packages, hook, is_in_the_nvd):  # noqa: F811
    """Whatever is not known about an unimportant CVE of the same version."""
    if not is_in_the_nvd:
        Vulnerability.objects.all().delete()
    hook.choose("cve")
    urgent(packages[0], 9)
    assert "CVE-2026-0009" in hook.look()[0][1]
    findings = packages[0].findings.filter(cve="CVE-2026-0009")
    findings.update(closed_at=timezone.now())
    assert hook.look() == []
    findings.update(closed_at=None)
    assert "CVE-2026-0009" in hook.look()[0][1]


def test_a_cve_that_becomes_urgent_is_told_again(packages, hook):  # noqa: F811
    hook.choose("cve", threshold=4)
    values = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    packages[1].findings.create(cve="CVE-2026-0009", **values)
    assert "Not scored" in hook.look()[0][1]
    Epss.objects.create(cve="CVE-2026-0009", score=0.001, percentile=0.1)
    assert hook.look() == []
    Epss.objects.filter(cve="CVE-2026-0009").update(score=0.3)
    assert "P1 urgent" in hook.look()[0][1]
    assert hook.look() == []
    content = {"exploited": "2026-12-20", "scores": [], "configurations": []}
    values = {"published_at": timezone.now(), "modified_at": timezone.now(), "content": content}
    Vulnerability.objects.create(cve="CVE-2026-0009", **values)
    assert "known to be exploited" in hook.look()[0][1]
    assert hook.look() == []
    # It is P1 because of that: its scores change nothing.
    for score in (0.001, 0.9):
        Epss.objects.filter(cve="CVE-2026-0009").update(score=score)
        assert hook.look() == []


def test_only_the_versions_of_the_named_servers(packages, hook):  # noqa: F811
    tag = Tag.objects.create(name="Web")
    tag.servers.set(Server.objects.filter(name="web-1"))
    hook.choose("cve", is_limited=True, tags=[tag], threshold=4)
    other = CheckedPackage.objects.get(pk=packages[1].pk)
    other.pk, other.version = None, "2.0-1"
    other.save()
    names = {"name": "other", "origin": "package", "provider": "distribution"}
    names |= {"source_package": "other", "source_version": "2.0-1", "full_version": "2.0-1"}
    Installation.objects.filter(server__name="web-2", component__name="other").update(
        version="2.0", **names
    )
    values = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    for row in (packages[1], other):
        row.findings.create(cve="CVE-2026-0009", **values)
    [(_, text)] = hook.look()
    assert "other 1.0-1, without a fix (web-1)" in text and "2.0" not in text


def test_tags_and_ignored_software(packages, hook):  # noqa: F811
    tag = Tag.objects.create(name="Web")
    tag.servers.set(Server.objects.filter(name="web-3"))
    hook.choose("cve", is_limited=True, tags=[tag], threshold=4)
    values = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    packages[1].findings.create(cve="CVE-2026-0009", **values)  # not on web-3
    assert hook.look() == []
    tag.servers.add(Server.objects.get(name="web-1"))
    [(_, text)] = hook.look()
    assert "web-1" in text and "web-2" not in text
    assert Delivery.objects.latest("pk").path == f"/cves/?tag={tag.pk}"
    other = Tag.objects.create(name="Other")
    Notification.objects.get().tags.add(other)
    packages[1].findings.create(cve="CVE-2026-0008", **values)
    assert hook.look()
    assert Delivery.objects.latest("pk").path == "/cves/"  # one tag would hide the other
    other.delete()
    tag.delete()
    packages[1].findings.create(cve="CVE-2026-0010", **values)
    assert hook.look() == []  # never the servers that nobody chose
    Notification.objects.update(is_limited=False)
    Notification.objects.get().ignored.set(Component.objects.filter(name="other"))
    assert all(" other " not in text for _, text in hook.look())


def test_the_end_of_life(add, dates, hook):  # noqa: F811
    server = add("web-1", {"tool": "3.1"})
    hook.choose("eol")
    install(server, "tool", "2.5")
    [(_, text)] = hook.look()
    assert text.startswith("- tool 2.5, end of life on 20") and "(web-1)" in text
    assert hook.look() == []
    install(server, "tool", "2.6")  # the same date
    assert hook.look() == []
    # The date is moved away, then comes back sooner than the first one.
    today = timezone.now().date()
    Cycle.objects.filter(name="2").update(eol_date=today + timedelta(days=900))
    assert hook.look() == []
    Cycle.objects.filter(name="2").update(eol_date=today + timedelta(days=20))
    [(_, text)] = hook.look()
    assert "tool 2.5, 2.6, end of life on" in text
    install(server, "tool", "1.5")
    install(server, "other", "1")  # not known: never told as an end of life
    [(_, text)] = hook.look()
    assert text.startswith("- tool 1.5, end of life since 20") and "other" not in text


CHANGES = ("installed", "removed", "updated")


def test_changes(add, hook):  # noqa: F811
    servers = [add(f"web-{number}", {"tool": "1.0", "gone": "2"}) for number in (1, 2)]
    hook.choose(*CHANGES)
    now = timezone.now()
    Installation.objects.filter(component__name="tool").update(ended_at=now)
    for server in servers:
        install(server, "tool", "1.1", first_seen=now)
    install(servers[0], "new", "5", first_seen=now)
    Installation.objects.filter(server=servers[1], component__name="gone").update(ended_at=now)
    new = Server.objects.create(name="web-3", address="192.0.2.1")
    install(new, "tool", "1.1", first_seen=now)
    install(new, "other", "1", first_seen=now)
    # Only the revision changes, then only the origin.
    revised, moved = add("web-4", {"tool": "1.0"}), add("web-5", {"tool": "1.0"})
    Installation.objects.filter(server__in=[revised, moved]).update(ended_at=now)
    row = install(revised, "tool", "1.0", first_seen=now)
    Installation.objects.filter(pk=row.pk).update(full_version="1.0-2")
    install(moved, "tool", "1.0", origin="package", first_seen=now)
    found = dict(hook.look())
    assert found["installed"].splitlines() == [
        "- First collection, 2 software found (web-3)",
        "- new installed: 5 (web-1)",
    ]
    assert found["removed"] == "- gone removed: 2 (web-2)"
    assert "- tool updated: 1.0 → 1.0-2 (web-4)" in found["updated"]
    assert "- tool updated: 1.0 (Docker image) → 1.0 (Package) (web-5)" in found["updated"]
    assert "- tool updated: 1.0 → 1.1 (web-1, web-2)" in found["updated"]
    assert hook.look() == []


def test_changes_of_a_long_stop_are_told(add, hook):  # noqa: F811
    server = add("web-1", {"tool": "1.0"})
    hook.choose("installed")
    Notification.objects.update(looked_at=timezone.now() - timedelta(days=9))
    install(server, "new", "5", first_seen=timezone.now() - timedelta(days=8))
    assert "new installed: 5" in hook.look()[0][1]


def test_a_suspended_or_deleted_server_removes_nothing(add, hook):  # noqa: F811
    server, other = (add(name, {"tool": "1.0"}) for name in ("web-1", "web-2"))
    hook.choose(*CHANGES)
    Server.objects.filter(pk=server.pk).update(is_suspended=True)
    server.installations.update(ended_at=timezone.now())
    other.delete()
    assert hook.look() == []


def test_a_deleted_component_is_not_a_first_collection(add, hook):  # noqa: F811
    server = add("web-1", {"tool": "1.0"})
    Job.objects.filter(server=server).update(finished_at=timezone.now() - timedelta(hours=2))
    hook.choose(*CHANGES)
    install(server, "new", "5", first_seen=timezone.now())
    [(_, text)] = hook.look()
    assert "new installed: 5" in text
    Component.objects.get(name="tool").delete()
    assert hook.look() == []


class Host:
    """What the collections of one server find."""

    def __init__(self, monkeypatch):
        self.server = Server.objects.create(name="web-1", address="192.0.2.1")
        self.found = {}  # {target: version, None when it cannot be known}
        self.is_reached = True

        class Session:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

        class Probe:
            system, release, is_reliable = "", "", True

            def __init__(probe, *_):
                pass

            def detect(probe, detector):
                version = self.found.get(detector.target, "")
                if version is None:
                    return Detection(State.UNKNOWN, reason="Permission denied.")
                one = Found("tool", version, version)
                return Detection(State.PRESENT, (one,)) if version else Detection(State.ABSENT)

            def pins(probe):
                return None, "Not read."

        def contact(author, server, detect, save):
            if not self.is_reached:
                return ConnectionStatus.UNREACHABLE
            status, _ = detect(server)
            save(server)
            return status

        monkeypatch.setattr(collect.ssh, "connect", lambda *_: Session())
        monkeypatch.setattr(collect, "Probe", Probe)
        monkeypatch.setattr(collect, "contact", contact)

    def collect(self, **found):
        self.found |= found
        job = Job.objects.create(
            type="collect", server=self.server, status="running", started_at=timezone.now()
        )
        status, message, *unknown = collect.run(job)
        Job.objects.filter(pk=job.pk).update(
            status=status, unknown=unknown[0] if unknown else [], finished_at=timezone.now()
        )
        return status


@pytest.fixture
def host(db, monkeypatch):
    return Host(monkeypatch)


@pytest.fixture
def tool(host):
    component = Component.objects.create(name="tool")
    component.detectors.create(type="command", target="tool")
    host.collect(tool="1.0")
    host.collect()
    return component


def test_the_first_collection_is_told(host, hook):
    """Even when the detectors are more recent than everything that was collected."""
    hook.add(*CHANGES)
    component = Component.objects.create(name="tool")
    component.detectors.create(type="command", target="tool")
    host.collect(tool="1.0")
    [(event, text)] = hook.look()
    assert (event, text) == ("installed", "- First collection, 1 software found (web-1)")
    host.collect()
    assert hook.look() == []


@pytest.mark.parametrize("is_new", [True, False])
def test_another_contact_point_does_not_receive_the_past(host, tool, hook, admin, is_new):
    """What came while the former one was disabled is not told by the new one."""
    if not is_new:
        hook.choose(*CHANGES)
    Contact.objects.update(is_enabled=False)
    hook.choose(*CHANGES)
    host.collect(tool="2.0")
    other = Contact.objects.create(name="Other", place="other.example.com")
    for row in Notification.objects.all():
        data = {"name": row.name, "is_enabled": "on", "contact": other.pk, "scope": "all"}
        data |= {"grouping": "all", "frequency": "now", "weekday": 0, "at": "08:00"}
        form = NotificationForm(data | {"time_zone": "UTC"}, instance=row)
        assert form.is_valid(), form.errors
        services.save_notification(admin, form)
    assert hook.look() == []
    host.collect(tool="3.0")
    assert [event for event, _ in hook.look()] == ["updated"]


def test_saving_a_title_keeps_what_the_worker_wrote(hook, admin):
    [row] = hook.add("eol", days=30)
    late = timezone.now()
    Notification.objects.update(looked_at=late)
    row.looked_at = late - timedelta(days=9)
    data = {"name": "New", "is_enabled": "on", "contact": row.contact_id, "scope": "all"}
    data |= {"grouping": "all", "frequency": "now", "weekday": 0, "at": "08:00", "days": 30}
    form = NotificationForm(data | {"time_zone": "UTC", "title": "x"}, instance=row)
    assert form.is_valid(), form.errors
    services.save_notification(admin, form)
    row.refresh_from_db()
    assert (row.name, row.title, row.looked_at) == ("New", "x", late)


def test_a_failure_never_removes(host, tool, hook):
    hook.choose(*CHANGES)
    host.collect(tool=None)
    host.is_reached = False
    assert host.collect(tool="") == "failed"
    assert hook.look() == []
    host.is_reached = True
    host.collect()
    assert hook.look() == [("removed", "- tool removed: 1.0 (web-1)")]
    host.collect(tool="1.2")
    assert hook.look() == [("installed", "- tool installed: 1.2 (web-1)")]
    host.collect(tool="1.3")
    assert hook.look() == [("updated", "- tool updated: 1.2 → 1.3 (web-1)")]


def new_detector(tool):
    tool.detectors.create(type="command", target="other")


def changed_detector(tool):
    detector = tool.detectors.get()
    detector.target = "other"
    detector.save()


def no_more_detector(tool):
    new_detector(tool)
    tool.detectors.get(target="tool").delete()


def created(tool):
    new = Component.objects.create(name="new")
    new.detectors.create(type="command", target="other")


def enabled(tool):
    tool.is_active = True
    tool.save()


def hidden(tool):
    other = Component.objects.create(name="new")
    other.detectors.create(type="command", target="other")
    tool.ignored_if_present = other
    tool.save()


@pytest.mark.parametrize(
    ("act", "target"),
    [
        (new_detector, "other"),
        (changed_detector, "other"),
        (no_more_detector, "other"),
        (created, "other"),
        (enabled, "tool"),
        (hidden, "other"),
    ],
)
@pytest.mark.parametrize("is_known_at_once", [True, False])
def test_a_change_of_the_catalog_tells_nothing(host, tool, hook, act, target, is_known_at_once):
    if act == enabled:
        Component.objects.update(is_active=False)
    hook.choose(*CHANGES)
    act(tool)
    assert hook.look() == []
    host.collect(**{target: "7.0" if is_known_at_once else None})
    host.collect(**{target: "7.0"})
    assert hook.look() == []
    # Then what happens on the server is told again.
    host.collect(**{target: "8.0"})
    assert [event for event, _ in hook.look()] == ["updated"]


@pytest.fixture
def suite(tool):
    """It hides `tool` where it is installed."""
    created = Component.objects.create(name="Suite")
    created.detectors.create(type="command", target="suite")
    tool.ignored_if_present = created
    tool.save()
    return created


def test_what_hides_a_software_does_not_remove_it(host, suite, hook):
    host.collect()
    hook.choose(*CHANGES)
    host.collect(suite="9.0")
    assert hook.look() == [("installed", "- Suite installed: 9.0 (web-1)")]
    host.collect(suite="")  # `tool` is visible again: it never moved
    assert hook.look() == [("removed", "- Suite removed: 9.0 (web-1)")]
    host.collect(tool="")
    assert hook.look() == [("removed", "- tool removed: 1.0 (web-1)")]
    host.collect(tool="2.0")
    assert hook.look() == [("installed", "- tool installed: 2.0 (web-1)")]


def test_shown_after_what_hid_it_was_removed_during_a_failure(host, suite, hook):
    host.collect(suite="9.0")
    hook.choose(*CHANGES)
    host.collect(suite="", tool=None)
    assert [event for event, _ in hook.look()] == ["removed"]
    host.collect(tool="1.0")
    assert hook.look() == []


def test_really_removed_with_what_hides_it(host, suite, hook):
    host.collect()
    hook.choose(*CHANGES)
    host.collect(suite="9.0", tool="")
    assert [event for event, _ in hook.look()] == ["installed", "removed"]


@pytest.mark.parametrize("is_old", [True, False])
@pytest.mark.parametrize("name", ["tool", "renamed"])
def test_never_determined_is_not_installed(host, hook, is_old, name):
    component = Component.objects.create(name="tool")
    component.detectors.create(type="command", target="tool")
    if is_old:  # not changed since the application records it
        Component.objects.update(detection_changed_at=None)
    host.collect(tool=None)
    hook.choose(*CHANGES)
    component.refresh_from_db()
    component.name = name
    component.save()
    assert Fleet().servers[host.server.pk].undetermined == [name]
    host.collect(tool="1.0")
    assert hook.look() == []
    host.collect(tool="2.0")
    assert [event for event, _ in hook.look()] == ["updated"]


def test_a_component_that_is_disabled_no_longer_hides(host, suite, hook):
    host.collect(suite="9.0")
    hook.choose(*CHANGES)
    before = timezone.now()
    suite.is_active = False
    suite.save()
    assert Component.objects.get(name="tool").detection_changed_at > before
    host.collect()
    assert hook.look() == []


def test_a_deleted_component_tells_nothing(host, tool, hook):
    hook.choose(*CHANGES)
    tool.delete()
    host.collect(tool="")
    host.collect()
    assert hook.look() == []


def test_a_component_shown_again_is_not_installed(host, tool, hook):
    """What hid it is deleted."""
    other = Component.objects.create(name="other")
    other.detectors.create(type="command", target="other")
    tool.ignored_if_present = other
    tool.save()
    host.collect(other="7.0")
    host.collect()
    hook.choose(*CHANGES)
    other.delete()
    host.collect()
    assert tool.installations.filter(ended_at=None).exists()
    assert hook.look() == []


def test_late_servers(add, hook):  # noqa: F811
    add("web-1", {}), add("web-2", {}, is_suspended=True)
    hook.choose("late")
    new = add("web-3", {}, age=None)
    Job.objects.create(type="collect", server=new, status="failed")
    assert hook.look() == []  # it was just added
    Job.objects.filter(server=new).update(created_at=timezone.now() - timedelta(days=4))
    assert hook.look() == [("late", "- Never collected (web-3)")]
    Job.objects.filter(type="collect", status="done").update(
        started_at=timezone.now() - timedelta(days=4)
    )
    [(_, text)] = hook.look()
    assert text.startswith("- Not collected since") and "(web-1)" in text
    assert hook.look() == []


def test_the_first_download_of_the_nvd_waits(hook):
    hook.add("waiting")
    assert "NVD: confirm the first download" in hook.look()[0][1]
    assert hook.look() == []


def test_what_waits_for_a_person(add, hook):  # noqa: F811
    server = add("web-1", {})
    hook.choose("waiting")
    install(server, "tool", "1.0")
    Server.objects.update(pending_host_key="ssh-ed25519 AAAA")
    [(_, text)] = hook.look()
    assert "Host key to approve (web-1)" in text
    assert "tool: choose the product of its end-of-life dates" in text
    assert hook.look() == []
    Server.objects.update(pending_host_key="ssh-ed25519 BBBB")  # another one
    assert "Host key" in hook.look()[0][1]


def test_each_server_is_counted(hook):
    lines = [(item("same"), frozenset([number])) for number in range(40)]
    for event, expected in (("late", 40), ("cve", 1)):
        same = [(Item("x", "same"), servers) for _, servers in lines]
        title, _, count = message(event, same)
        assert count == expected and f" {expected} " in title


def test_recent_data_is_not_told(hook):
    now = timezone.now()
    hook.add("data")
    Import.objects.create(succeeded_at=now, generated_at=now)
    assert hook.look() == []


def test_old_data_is_told(db, hook):
    """Without it, a webhook that stays silent would look like good news."""
    hook.choose("data")
    old = timezone.now() - timedelta(days=9)
    Import.objects.create(succeeded_at=old, generated_at=old)
    [(_, text)] = hook.look()
    assert text == f"- endoflife.date: last data of {old:%Y-%m-%d}"
    # The import succeeds each day, while the site publishes nothing.
    Import.objects.update(succeeded_at=timezone.now())
    assert hook.look() == []


def test_nothing_is_lost_when_the_job_is_interrupted(packages, hook):  # noqa: F811
    hook.choose("cve", threshold=4)
    values = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    packages[1].findings.create(cve="CVE-2026-0009", **values)
    with pytest.raises(Interrupted):
        watch.run(Job.objects.create(type="notify", status="interrupted"))
    assert not Delivery.objects.exists()
    assert len(hook.look()) == 1


# When the worker looks


def test_when_it_looks(hook):
    now = timezone.now()
    assert not watch.is_due(now)  # nothing is told
    hook.add("cve")
    assert watch.is_due(now)
    Watch.objects.create(pk=1, started_at=now - timedelta(minutes=2))
    Job.objects.create(type="collect", status="done", finished_at=now)
    assert not watch.is_due(now)  # it waits for the other changes
    Watch.objects.update(started_at=now - timedelta(minutes=6))
    assert watch.is_due(now)
    Job.objects.update(finished_at=now - timedelta(minutes=7))
    assert not watch.is_due(now)
    Watch.objects.update(started_at=now - timedelta(minutes=61))
    assert watch.is_due(now)
    # At a chosen time.
    Notification.objects.update(next_at=now + timedelta(minutes=1))
    assert not watch.is_due(now)
    Watch.objects.update(started_at=now - timedelta(minutes=6))
    assert watch.is_due(now + timedelta(minutes=1))
    Contact.objects.update(is_enabled=False)
    assert not watch.is_due(now + timedelta(minutes=1))
    Contact.objects.update(is_enabled=True)
    Notification.objects.update(is_enabled=False)
    assert not watch.is_due(now + timedelta(minutes=1))


def test_two_notifications_with_their_own_time(packages, hook):  # noqa: F811
    """P1 at once, and everything each day."""
    hook.choose("cve")
    daily = {"template": "cve", "threshold": 4, "frequency": "day", "looked_at": timezone.now()}
    daily = hook.contact.notifications.create(name="Daily", **daily)
    watch.record_present([daily.pk])
    Notification.objects.filter(pk=daily.pk).update(next_at=timezone.now() + timedelta(hours=5))
    values = {"kind": "open", "is_minor": False, "opened_at": timezone.now()}
    urgent(packages[1], 11)
    packages[1].findings.create(cve="CVE-2026-0012", **values)
    [(_, text)] = hook.look()
    assert "CVE-2026-0011" in text and "CVE-2026-0012" not in text
    assert hook.look() == []
    Notification.objects.filter(pk=daily.pk).update(next_at=timezone.now())
    [(_, text)] = hook.look()
    assert "CVE-2026-0011" in text and "CVE-2026-0012" in text
    daily.refresh_from_db()
    assert daily.next_at > timezone.now()
    assert hook.look() == []


def test_an_old_change_is_not_told_twice(add, hook):  # noqa: F811
    """One notification looks far in the past, another one already told it."""
    server = add("web-1", {"tool": "1.0"})
    hook.choose("installed")
    install(server, "new", "5", first_seen=timezone.now() - timedelta(days=3))
    Notification.objects.update(looked_at=timezone.now() - timedelta(days=4))
    assert len(hook.look()) == 1
    hook.look()  # what was told so long ago is forgotten
    assert not Known.objects.filter(told_at__lt=timezone.now() - timedelta(days=1)).exists()
    old = {"looked_at": timezone.now() - timedelta(days=6), "template": "installed"}
    hook.contact.notifications.create(name="Weekly", frequency="week", **old)
    assert len(hook.look()) == 1  # only the weekly one
    assert hook.look() == []


def test_the_days_before_the_end(add, dates, hook):  # noqa: F811
    server = add("web-1", {})
    hook.choose("eol", days=30)
    today = timezone.now().date()
    Cycle.objects.filter(name="2").update(eol_date=today + timedelta(days=31))
    install(server, "tool", "2.5")
    assert hook.look() == []
    Cycle.objects.filter(name="2").update(eol_date=today + timedelta(days=30))
    assert "tool 2.5, end of life on" in hook.look()[0][1]
    # More than the 6 months of the pages.
    hook.choose("eol", days=400)
    Cycle.objects.filter(name="2").update(eol_date=today + timedelta(days=390))
    assert "tool 2.5, end of life on" in hook.look()[0][1]


def test_a_failure_does_not_stop_the_messages(hook, monkeypatch):
    hook.contact.deliveries.create(event="cve", title="x")
    hook.add("cve")
    monkeypatch.setattr(watch, "read", lambda *_: 1 / 0)
    services.request_due()
    run_next()
    job = Job.objects.get()
    assert job.status == "failed" and "could not be read" in job.message
    assert hook.contact.deliveries.get().state == "failed"  # it was tried: no address is stored
    assert not watch.is_due(timezone.now())  # not in a loop


# Pages


def form(hook, **fields):
    values = {"name": "Mine", "is_enabled": "on", "contact": hook.contact.pk, "threshold": 2}
    values |= {"scope": "all", "grouping": "all", "frequency": "now", "weekday": 0}
    return values | {"at": "08:00", "time_zone": "UTC"} | fields


NEW = "/webhooks/notifications/new/"


def test_a_notification_is_added(admin_client, hook, packages):  # noqa: F811
    urgent(packages[1], 10)
    assert "New CVEs" in admin_client.get(NEW).content.decode()
    assert "Days before" not in admin_client.get(f"{NEW}cve/").content.decode()
    assert admin_client.get(f"{NEW}x/").status_code == 404
    assert admin_client.post(f"{NEW}cve/", form(hook)).status_code == 302
    entry = AuditEntry.objects.first()
    assert entry.details["template"] == "New CVEs" and "P1 and P2" in entry.details["CVEs"]
    assert not Delivery.objects.exists() and hook.look() == []  # the past
    urgent(packages[1], 11)
    [(event, text)] = hook.look()
    assert event == "cve" and "CVE-2026-0011" in text and "CVE-2026-0010" not in text
    # The same template, another time.
    second = form(hook, name="Second", frequency="week", weekday=2, at="09:30", grouping="cve")
    assert admin_client.post(f"{NEW}cve/", second).status_code == 302
    page = admin_client.get("/webhooks/").content.decode()
    assert "Wednesday, 09:30, UTC" in page and "One message for each CVE" in page
    assert Notification.objects.get(name="Second").next_at > timezone.now()


def test_the_tags_of_a_notification(admin_client, hook):
    tag = Tag.objects.create(name="Web")
    data = form(hook, scope="tags", tags=[tag.pk])
    assert admin_client.post(f"{NEW}cve/", data).status_code == 302
    assert Notification.objects.get().is_limited
    page = admin_client.get(f"/tags/{tag.pk}/delete/").content.decode()
    assert "It limits: Notification Mine." in page
    tag.delete()
    assert "Its tags were deleted" in admin_client.get("/webhooks/").content.decode()


@pytest.mark.parametrize(
    ("template", "change"),
    [
        ("cve", {"scope": "tags"}),
        ("cve", {"threshold": 9}),
        ("eol", {"days": 0}),
        ("eol", {"days": 30, "grouping": "cve"}),
        ("cve", {"title": "{{ secret }}"}),
        ("cve", {"text": "{{ list"}),
        ("cve", {"text": "{{ list }} {{list}}"}),
        ("cve", {"contact": 0}),
        ("cve", {"at": ""}),
    ],
)
def test_wrong_rules(admin_client, hook, template, change):
    page = admin_client.post(f"{NEW}{template}/", form(hook, **change))
    assert page.status_code == 200 and "errorlist" in page.content.decode()
    assert not Notification.objects.exists()


def test_the_preview_saves_nothing(admin_client, hook):
    data = form(hook, title="{{ subject }}!", grouping="software", action="preview")
    page = admin_client.post(f"{NEW}cve/", data).content.decode()
    assert "Example!" in page and "CVE-2026-0002" in page and "Nothing is saved yet" in page
    assert not Notification.objects.exists()
    assert not AuditEntry.objects.filter(action__startswith="notification").exists()


def urgent(checked, number):
    """One more urgent CVE."""
    cve = f"CVE-2026-{number:04}"
    checked.findings.create(cve=cve, kind="open", is_minor=False, opened_at=timezone.now())
    Epss.objects.create(cve=cve, score=0.2, percentile=0.99)


def test_nothing_is_lost_around_a_change_of_the_rules(admin_client, hook, packages):  # noqa: F811
    """What came just before is told with the former rules, what comes just after with the new."""
    hook.choose("cve")
    url = f"/webhooks/notifications/{Notification.objects.get().pk}/"
    urgent(packages[1], 11)
    assert admin_client.post(url, form(hook)).status_code == 302
    assert "CVE-2026-0011" in Delivery.objects.get().text
    urgent(packages[1], 12)
    # Neither the title nor the time changes what is new.
    assert admin_client.post(url, form(hook, title="Other")).status_code == 302
    assert Delivery.objects.count() == 1
    [(_, text)] = hook.look()
    assert "CVE-2026-0012" in text and "CVE-2026-0011" not in text


@pytest.mark.parametrize("field", ["days", "scope", "ignored", "threshold"])
def test_wider_rules_do_not_tell_the_past(admin_client, hook, packages, field, add, dates):  # noqa: F811
    template = "eol" if field == "days" else "cve"
    tag, narrow = Tag.objects.create(name="Web"), {"threshold": 1} if template == "cve" else {}
    if field == "days":
        add("ending", {"tool": "2.0"})  # in 30 days
        narrow, wide = {"days": 10}, {"days": 90}
    else:
        urgent(packages[1], 12)
        everything = {"ignored": [row.pk for row in Component.objects.all()]}
        own = {"scope": {"scope": "tags", "tags": [tag.pk]}, "ignored": everything}
        wide, narrow = {"threshold": 4}, {"threshold": 4} | own.get(field, {"threshold": 1})
    assert admin_client.post(f"{NEW}{template}/", form(hook, **narrow)).status_code == 302
    assert hook.look() == []
    url = f"/webhooks/notifications/{Notification.objects.get().pk}/"
    assert admin_client.post(url, form(hook, **wide)).status_code == 302
    assert hook.look() == []


def test_the_next_time_follows_the_form_and_a_long_stop(admin_client, hook, packages):  # noqa: F811
    assert admin_client.post(f"{NEW}cve/", form(hook)).status_code == 302
    row = Notification.objects.get()
    url = f"/webhooks/notifications/{row.pk}/"
    admin_client.post(url, form(hook, frequency="week"))
    row.refresh_from_db()
    assert row.next_at > timezone.now()
    past = timezone.now() - timedelta(days=30)
    Notification.objects.update(is_enabled=False, next_at=past)
    admin_client.post(url, form(hook, frequency="week"))
    row.refresh_from_db()
    assert row.is_enabled and row.next_at > timezone.now()
    urgent(packages[1], 12)
    assert hook.look() == []  # it waits for its day


@pytest.mark.parametrize("is_contact", [True, False])
def test_what_is_enabled_again_does_not_tell_the_past(admin_client, hook, packages, is_contact):  # noqa: F811
    hook.choose("cve")
    if is_contact:
        Contact.objects.update(is_enabled=False)
        url = f"/webhooks/contacts/{hook.contact.pk}/"
        data = {"name": "Chat", "method": "POST", "format": "text", "body": "x"}
        data |= {"shown_site": "chat.example.com", "is_enabled": "on"}
    else:
        Notification.objects.update(is_enabled=False)
        url, data = f"/webhooks/notifications/{Notification.objects.get().pk}/", form(hook)
    urgent(packages[1], 12)
    assert hook.look() == []
    assert admin_client.post(url, data).status_code == 302
    urgent(packages[1], 13)  # before the worker looks
    [(_, text)] = hook.look()
    assert text.count("CVE-") == 1 and "CVE-2026-0013" in text


def test_the_example_of_a_notification(admin_client, hook):
    hook.add("eol")
    url = f"/webhooks/notifications/{Notification.objects.get().pk}/test/"
    for expected in ("Test message requested", "a test message already waits"):
        assert expected in admin_client.post(url, follow=True).content.decode()
    delivery = Delivery.objects.get()
    assert delivery.is_test and delivery.event == "eol" and "nothing below is real" in delivery.text


def test_the_links_never_come_from_the_request(admin_client, settings, hook):
    settings.ALLOWED_HOSTS = ["*"]
    page = admin_client.get("/webhooks/address/", headers={"host": "evil.example.com"})
    assert f"https://{settings.SITE_HOST}" in page.content.decode()
    assert services.site_url("/cves/") == f"https://{settings.SITE_HOST}/cves/"
    wrong = admin_client.post("/webhooks/address/", {"address": "http://guard.example.com"})
    assert "without a path" in wrong.content.decode()
    data = {"address": "https://guard.example.com/"}
    assert admin_client.post("/webhooks/address/", data).status_code == 302
    assert services.site_url("/cves/") == "https://guard.example.com/cves/"
    assert AuditEntry.objects.first().details == {"address": "https://guard.example.com"}
    admin_client.post("/webhooks/address/", {"address": ""})
    assert services.site_url("/") == f"https://{settings.SITE_HOST}/"


def test_a_contact_takes_its_notifications_with_it(admin_client, hook):
    hook.add("cve")
    url = f"/webhooks/contacts/{hook.contact.pk}/delete/"
    assert "deleted too: cve." in admin_client.get(url).content.decode()
    admin_client.post(url)
    assert not Notification.objects.exists()


def test_a_deleted_notification_keeps_its_messages(admin_client, hook):
    [notification] = hook.add("cve")
    notification.deliveries.create(contact=hook.contact, title="Title")
    admin_client.post(f"/webhooks/notifications/{notification.pk}/delete/")
    assert Delivery.objects.get().contact == hook.contact


def test_a_message_that_was_not_sent_is_visible(admin_client, client, make_user, hook):
    delivery = hook.contact.deliveries.create(event="cve", title="Title", state="failed")
    text = "Messages of the webhooks that were not sent: 1"
    assert text in admin_client.get("/").content.decode()
    page = admin_client.get("/webhooks/messages/?state=wrong").content.decode()
    assert "Title" in page and "Send again" in page
    assert "Title" not in admin_client.get("/webhooks/messages/?state=sent").content.decode()
    url = f"/webhooks/messages/{delivery.pk}/send/"
    Delivery.objects.update(asked_at=timezone.now() - timedelta(days=3))
    assert "will be sent again" in admin_client.post(url, follow=True).content.decode()
    delivery.refresh_from_db()
    assert delivery.state == "waiting" and timezone.now() - delivery.asked_at < timedelta(hours=1)
    assert AuditEntry.objects.first().action == "message sent again"
    assert (
        "Only a message that was not sent" in admin_client.post(url, follow=True).content.decode()
    )
    assert text not in admin_client.get("/").content.decode()
    client.force_login(make_user("bob", "manager"))
    Delivery.objects.update(state="failed")
    assert text not in client.get("/").content.decode()


def test_the_messages_of_a_disabled_contact_are_not_sent_again(admin_client, hook):
    delivery = hook.contact.deliveries.create(event="cve", title="Title", state="failed")
    Contact.objects.update(is_enabled=False)
    assert "Send again" not in admin_client.get("/webhooks/messages/").content.decode()
    admin_client.post(f"/webhooks/messages/{delivery.pk}/send/")
    assert Delivery.objects.get().state == "failed"


def test_the_past_is_cleaned(hook):
    now = timezone.now()
    old = now - timedelta(days=91)
    hook.contact.deliveries.create(title="old", state="sent", finished_at=old)
    hook.contact.deliveries.create(title="new", state="sent", finished_at=now)
    services.request_due()  # even without any notification
    run_next()
    assert [row.title for row in Delivery.objects.all()] == ["new"]
    for notification in hook.add("installed", "eol"):
        notification.known.create(key="1:x", servers=[1], told_at=old)
    hook.look()
    assert [row.notification.template for row in Known.objects.all()] == ["eol"]
