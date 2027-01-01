"""An installation that stays unknown is closed by an admin, and by nobody else."""

import threading
from datetime import timedelta

import pytest
from django.db import connection, transaction
from django.utils import timezone

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.commands import limited
from collect.closing import close, last_success, why_unknown
from collect.models import Installation
from dashboards.services import changes
from inventory.models import Server
from jobs.models import Job
from notify.watch import _changes

from .test_collect import component, current, dpkg, ended, run  # noqa: F401

REASON = "Uninstalled with the former tool of the team"
TOOL = {"type": "command", "target": "tool --version"}
FOUND, BROKEN = (0, b"tool 1.2.3"), (3, b"")


def is_undetermined(row):
    return bool(why_unknown(row, last_success(row.server)))


def replies(answer, **packages):
    return dpkg(**packages) | {limited("tool --version"): answer}


@pytest.fixture
def unknown(run):  # noqa: F811
    """`tool` was found, then could not be determined."""
    component("tool", TOOL)
    run(replies(FOUND))
    run(replies(BROKEN))
    row = Installation.objects.get()
    assert current() == [("tool", "1.2.3")] and is_undetermined(row)
    return row


def url(row):
    return f"/installations/{row.pk}/close/"


def test_an_admin_closes_it_with_a_reason(unknown, admin_client, run):  # noqa: F811
    assert url(unknown) in run.page
    page = admin_client.get(url(unknown)).content.decode()
    assert "1.2.3" in page and "status 3" in page
    # Without a reason, nothing changes.
    assert admin_client.post(url(unknown), {"reason": "short"}).status_code == 200
    assert current() == [("tool", "1.2.3")]

    response = admin_client.post(url(unknown), {"reason": REASON}, follow=True)
    page = response.content.decode()
    assert current() == [] and ended() == [("tool", "1.2.3")]
    assert REASON in page and "Closed by an admin" in page
    assert "Not determined: 1" in page  # still not known
    entry = AuditEntry.objects.first()
    assert (entry.action, entry.author_name) == ("installation closed", "alice")
    assert entry.object_name == "tool 1.2.3"
    assert entry.details["reason"] == REASON and entry.details["server"] == "web-1"


def test_it_opens_again_when_a_collection_finds_it(unknown, admin_client, run):  # noqa: F811
    admin_client.post(url(unknown), {"reason": REASON})
    run(replies(BROKEN))
    assert current() == []
    run(replies(FOUND))
    assert current() == [("tool", "1.2.3")] and ended() == [("tool", "1.2.3")]
    assert REASON in run.page  # the history keeps the decision


def test_what_is_known_is_never_closed_by_hand(admin_client, run):  # noqa: F811
    component("tool", TOOL)
    run(replies(FOUND))
    row = Installation.objects.get()
    assert url(row) not in run.page
    page = admin_client.post(url(row), {"reason": REASON}).content.decode()
    assert "found by the last collection" in page and current() == [("tool", "1.2.3")]
    assert not AuditEntry.objects.filter(action="installation closed").exists()


def test_a_version_that_was_just_found_is_not_closed(admin_client, run):  # noqa: F811
    """Another detector of the same component failed."""
    component("tool", "tool", TOOL)
    run(replies(BROKEN, tool="1.2.3-1"))
    row = Installation.objects.get()
    assert Job.objects.first().unknown and not is_undetermined(row)
    admin_client.post(url(row), {"reason": REASON})
    assert current() == [("tool", "1.2.3")]


def test_a_collection_that_finds_it_meanwhile_wins(unknown, admin_client, run):  # noqa: F811
    admin_client.get(url(unknown))
    run(replies(FOUND))
    admin_client.post(url(unknown), {"reason": REASON})
    assert current() == [("tool", "1.2.3")]


def test_the_same_form_sent_twice(unknown, admin_client):
    for _ in range(2):
        admin_client.post(url(unknown), {"reason": REASON})
    assert AuditEntry.objects.filter(action="installation closed").count() == 1


def test_a_failed_collection_changes_nothing_to_what_is_unknown(unknown):
    job = Job.objects.first()
    now = timezone.now()
    values = {"type": "collect", "server": unknown.server, "status": "failed"}
    Job.objects.create(started_at=now, finished_at=now, **values)
    assert is_undetermined(unknown) and job.unknown


@pytest.mark.parametrize("role", [Role.VIEWER, Role.MANAGER])
def test_only_an_admin(unknown, client, make_user, role):
    client.force_login(make_user("bob", role))
    page = client.get(f"/servers/{unknown.server_id}/").content.decode()
    assert "Not determined: 1" in page and url(unknown) not in page
    assert client.post(url(unknown), {"reason": REASON}).status_code == 403
    assert current() == [("tool", "1.2.3")]


def test_the_changes_say_who_decided(unknown, admin_client):
    since = timezone.now() - timedelta(minutes=5)
    # Not the first collection of this server, whose changes are told as a whole.
    old = Job.objects.last()
    old.started_at = old.finished_at = timezone.now() - timedelta(days=9)
    old.save()
    Installation.objects.update(first_seen=old.started_at, last_seen=old.started_at)
    admin_client.post(url(unknown), {"reason": REASON})
    assert [text for _, text, _ in changes(timezone.now())][0] == "Closed by an admin"
    assert "Closed by an admin" in admin_client.get("/changes/").content.decode()
    # It is not a change of the server: nobody is told.
    assert not any(_changes(since).values())


def test_the_lists_say_that_a_person_closed_it(unknown, admin_client):
    admin_client.post(url(unknown), {"reason": REASON})
    page = admin_client.get("/dashboards/places/?status=removed").content.decode()
    assert "Closed by an admin" in page
    for name, query in (("places", "status=removed"), ("history", f"server={unknown.server_id}")):
        answer = admin_client.post(f"/dashboards/export/{name}/?{query}", {"format": "csv"})
        assert "losed by an admin" in b"".join(answer).decode("utf-8-sig"), name


def test_a_collection_that_only_kept_the_name(unknown):
    Job.objects.filter(pk=Job.objects.first().pk).update(
        unknown=[{"component": "tool", "reason": "Old."}]
    )
    assert is_undetermined(unknown)


@pytest.mark.django_db(transaction=True)
def test_a_collection_that_is_saving_is_waited_for(unknown, admin):
    """It holds the lock of the server, and finds the software."""
    answers = []

    def other():
        answers.append(close(admin, unknown.pk, REASON))
        connection.close()

    thread = threading.Thread(target=other)
    with transaction.atomic():
        Server.objects.select_for_update().get(pk=unknown.server_id)
        thread.start()
        thread.join(1)
        assert thread.is_alive()
        Installation.objects.update(last_seen=timezone.now())
    thread.join(10)
    assert answers == [False] and current() == [("tool", "1.2.3")]
