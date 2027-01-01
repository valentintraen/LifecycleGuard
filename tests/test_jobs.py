import threading
import time
from datetime import timedelta
from io import StringIO
from unittest.mock import Mock

import pytest
from django.core.management import CommandError, call_command
from django.db import OperationalError, connection, transaction
from django.utils import timezone
from psycopg.errors import AdminShutdown, DiskFull

from audit.models import AuditEntry
from inventory.models import Server, Tag
from jobs import services
from jobs.management.commands import run_worker
from jobs.models import Heartbeat, Job
from jobs.services import MAX_DURATION, claim, enqueue, mark_interrupted, run_next

COLLECT = Job.Type.COLLECT
Status = Job.Status


@pytest.fixture
def servers(db):
    names = [f"web-{i}" for i in range(4)]
    return [Server.objects.create(name=name, address="192.0.2.1") for name in names]


@pytest.fixture
def handler(monkeypatch):
    """Replace the collection. Return the list of jobs that were run."""
    done = []

    def run(job):
        done.append(job.pk)
        return Status.DONE, "", [{"component": "<b>nginx</b>", "reason": "Denied."}]

    monkeypatch.setitem(services.HANDLERS, COLLECT, run)
    return done


def statuses():
    return list(Job.objects.order_by("pk").values_list("status", flat=True))


def make_old(job):
    Job.objects.filter(pk=job.pk).update(
        started_at=timezone.now() - MAX_DURATION - timedelta(seconds=1)
    )


# Queue


def test_jobs_are_run_in_order(servers, handler, admin):
    assert enqueue(admin, COLLECT, servers) == 4
    while run_next():
        pass
    assert handler == sorted(handler) and len(handler) == 4
    job = Job.objects.first()
    assert (job.status, job.requested_by, job.seconds) == (Status.DONE, admin, 0)


def test_duplicate_request_creates_a_single_job(servers, handler):
    assert enqueue(None, COLLECT, servers[:2]) == 2
    assert enqueue(None, COLLECT, servers) == 2
    claim()  # running is active too
    assert enqueue(None, COLLECT, servers) == 0
    assert Job.objects.count() == 4


def test_simultaneous_requests_create_a_single_job(servers, monkeypatch):
    """The other request is saved between the check and the insertion."""
    create = Job.objects.bulk_create

    def late(jobs, **options):
        Job.objects.create(type=COLLECT, server=servers[0])
        return create(jobs, **options)

    monkeypatch.setattr(Job.objects, "bulk_create", late)
    enqueue(None, COLLECT, servers[:1])
    assert Job.objects.count() == 1


@pytest.mark.django_db(transaction=True)
def test_a_job_being_taken_is_skipped_by_the_others(servers, handler):
    enqueue(None, COLLECT, servers[:2])
    taken = []

    def other_worker():
        taken.append(claim())
        taken.append(claim())
        connection.close()

    with transaction.atomic():
        first = claim()
        thread = threading.Thread(target=other_worker)
        thread.start()
        thread.join(10)
        assert not thread.is_alive()  # it did not wait for the lock
    assert taken[0].pk != first.pk and taken[1] is None


@pytest.mark.django_db(transaction=True)
def test_two_workers_never_take_the_same_job(handler):
    servers = [Server(name=f"s{i}", address="192.0.2.1") for i in range(40)]
    enqueue(None, COLLECT, Server.objects.bulk_create(servers))

    def worker():
        while run_next():
            pass
        connection.close()

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert len(handler) == len(set(handler)) == 40
    assert set(statuses()) == {Status.DONE}


def test_unexpected_error_does_not_block_the_queue(servers, monkeypatch):
    def broken(job):
        raise RuntimeError("private detail")

    monkeypatch.setitem(services.HANDLERS, COLLECT, broken)
    enqueue(None, COLLECT, servers[:1])
    assert run_next() and not run_next()
    job = Job.objects.get()
    assert job.status == Status.FAILED and "private" not in job.message


@pytest.mark.parametrize(
    ("cause", "message"),
    [
        (DiskFull, "The disk of the database is full."),
        (AdminShutdown, "Internal error: see the log of the worker."),
    ],
)
def test_a_full_disk_is_told(servers, monkeypatch, cause, message):
    """Whatever the job: "Internal error" would not say what to do."""

    def broken(job):
        try:
            raise cause("could not extend file private/path")
        except cause as error:
            raise OperationalError("private detail") from error

    monkeypatch.setitem(services.HANDLERS, COLLECT, broken)
    enqueue(None, COLLECT, servers[:1])
    assert run_next()
    job = Job.objects.get()
    assert (job.status, job.message) == (Status.FAILED, message)


# Interruption


def test_interrupted_job_is_reported_and_restarted(admin_client, servers, handler):
    enqueue(None, COLLECT, servers[:1])
    job = claim()
    assert mark_interrupted() == 0
    make_old(job)
    assert mark_interrupted() == 1
    content = admin_client.get("/jobs/").content.decode()
    assert "Interrupted" in content and "The worker stopped before the end." in content

    response = admin_client.post(f"/jobs/{job.pk}/restart/", follow=True)
    assert "requested again" in response.content.decode()
    assert statuses() == [Status.INTERRUPTED, Status.QUEUED]
    response = admin_client.post(f"/jobs/{job.pk}/restart/", follow=True)
    assert "already queued or running" in response.content.decode()
    assert run_next() and statuses() == [Status.INTERRUPTED, Status.DONE]


def test_late_result_of_an_interrupted_job_is_dropped(servers, monkeypatch):
    def slow(job):
        make_old(job)
        mark_interrupted()
        services.ensure_running(job)
        raise AssertionError("must not continue")

    monkeypatch.setitem(services.HANDLERS, COLLECT, slow)
    enqueue(None, COLLECT, servers[:1])
    assert run_next()
    assert statuses() == [Status.INTERRUPTED]


# Worker


@pytest.mark.django_db(transaction=True)
def test_worker_runs_the_jobs_then_stops(servers, handler, monkeypatch):
    enqueue(None, COLLECT, servers)
    handlers = {}
    monkeypatch.setattr(run_worker.signal, "signal", handlers.__setitem__)
    monkeypatch.setattr(run_worker, "IDLE_SECONDS", 0.05)
    beat = services.beat

    def supervise():
        beat()
        if len(handler) == 4:
            handlers[run_worker.signal.SIGTERM]()

    monkeypatch.setattr(run_worker, "supervise", supervise)
    monkeypatch.setattr(run_worker, "BEAT_SECONDS", 0.05)
    call_command("run_worker", "--threads", "2")
    assert set(statuses()) == {Status.DONE}
    call_command("run_worker", "--check")


def test_worker_survives_an_error(caplog):
    stop, calls = threading.Event(), []

    def action():
        calls.append(time.monotonic())
        if len(calls) == 1:
            raise RuntimeError("database unavailable")
        stop.set()

    thread = threading.Thread(target=run_worker.repeat, args=(stop, action, 0.01))
    thread.start()
    thread.join(5)
    assert len(calls) == 2 and "database unavailable" in caplog.text


def test_a_failed_action_of_the_start_does_not_stop_the_others(monkeypatch, caplog):
    done = []

    def fails():
        raise ValueError

    monkeypatch.setattr(services, "AT_START", [fails, lambda: done.append(1)])
    monkeypatch.setattr(run_worker, "connection", Mock())
    run_worker.at_start()
    assert done == [1] and "it will be called again" in caplog.text


def test_worker_check(db):
    with pytest.raises(CommandError):
        call_command("run_worker", "--check", stdout=StringIO())
    services.beat()
    services.beat()
    call_command("run_worker", "--check")
    Heartbeat.objects.update(seen_at=timezone.now() - timedelta(minutes=2))
    with pytest.raises(CommandError):
        call_command("run_worker", "--check")
    with pytest.raises(CommandError):
        call_command("run_worker", "--threads", "0")


# Pages


def test_job_page(admin_client, servers, handler):
    content = admin_client.get("/jobs/").content.decode()
    assert "No job." in content and "The worker does not answer" in content
    services.beat()
    enqueue(None, COLLECT, servers[:3])
    run_next()
    content = admin_client.get("/jobs/").content.decode()
    assert "The worker does not answer" not in content
    assert "Queued: 2. Running: 0." in content
    assert "Not determined: 1" in content and "&lt;b&gt;nginx" in content
    content = admin_client.get("/jobs/?status=done").content.decode()
    assert "web-0" in content and "web-1" not in content
    assert admin_client.get("/jobs/?status=x&page=x").status_code == 200


def test_server_page_follows_the_job(admin_client, servers, handler):
    url = f"/servers/{servers[0].pk}/"
    refresh = 'http-equiv="refresh"'
    admin_client.post(url + "collect/")
    content = admin_client.get(url).content.decode()
    assert "Queued" in content and "The worker does not answer" in content
    assert refresh not in content and "Collect now" not in content
    services.beat()
    assert refresh in admin_client.get(url).content.decode()
    response = admin_client.post(url + "collect/", follow=True)
    assert "already queued or running" in response.content.decode()
    run_next()
    content = admin_client.get(url).content.decode()
    assert refresh not in content and "Collect now" in content


def requested():
    return sorted(Job.objects.values_list("server__name", flat=True))


def test_collect_a_selection(admin_client, servers):
    Server.objects.filter(pk=servers[1].pk).update(is_suspended=True)
    chosen = [servers[0].pk, servers[1].pk, 999, "x"]
    response = admin_client.post("/servers/collect/", {"server": chosen}, follow=True)
    content = response.content.decode()
    assert "requested: 1." in content and "not contacted: 1." in content
    assert requested() == ["web-0"]
    response = admin_client.post("/servers/collect/", {"server": chosen[:1]}, follow=True)
    assert "Already queued or running: 1." in response.content.decode()


def test_collect_every_server_matching_the_filter(admin_client, servers):
    tag = Tag.objects.create(name="Web")
    for server in servers[:2]:
        server.tags.add(tag)
    page = admin_client.get(f"/servers/?tag={tag.pk}").content.decode()
    assert "Collect all 2 matching the filter" in page
    admin_client.post(f"/servers/collect/?tag={tag.pk}", {"action": "all"})
    assert requested() == ["web-0", "web-1"]


@pytest.mark.parametrize(
    ("query", "data"),
    [
        ("", {}),
        ("?tag=999", {"action": "all"}),
        ("?group=1", {"action": "all"}),
        ("?q=none", {"action": "all"}),
    ],
)
def test_nothing_selected_requests_nothing(admin_client, servers, query, data):
    response = admin_client.post(f"/servers/collect/{query}", data, follow=True)
    assert response.status_code == 200 and not Job.objects.exists()


# Audit log


def logged():
    entries = AuditEntry.objects.exclude(object_type="user").order_by("pk")
    return [(e.author_name, e.action, e.object_type, e.object_name, e.details) for e in entries]


def test_collection_request_is_logged_once(admin_client, servers):
    url = f"/servers/{servers[0].pk}/collect/"
    admin_client.post(url)
    admin_client.post(url)  # refused: already queued
    assert logged() == [("alice", "collection requested", "server", "web-0", {})]


def test_grouped_request_is_one_entry_with_the_servers_concerned(admin_client, servers):
    enqueue(None, COLLECT, servers[:1])
    Server.objects.filter(pk=servers[1].pk).update(is_suspended=True)
    AuditEntry.objects.all().delete()
    admin_client.post("/servers/collect/", {"action": "all"})
    details = {"servers": "web-2, web-3"}
    assert logged() == [
        ("alice", "collection requested", "job", "collection of 2 servers", details)
    ]
    content = admin_client.get("/audit/").content.decode()
    assert "2 servers" in content and "web-2, web-3" in content


def test_restart_is_logged(admin_client, servers):
    job = Job.objects.create(type=COLLECT, server=servers[0], status=Status.FAILED)
    admin_client.post(f"/jobs/{job.pk}/restart/")
    admin_client.post(f"/jobs/{job.pk}/restart/")  # refused: already queued
    assert logged() == [("alice", "job restarted", "server", "web-0", {"job": job.pk})]


def test_nothing_is_logged_without_a_job(admin_client, servers):
    Server.objects.update(is_suspended=True)
    admin_client.post(f"/servers/{servers[0].pk}/collect/")
    admin_client.post("/servers/collect/", {"action": "all"})
    admin_client.post("/servers/collect/", {})
    assert logged() == []


def test_jobs_and_their_entry_are_saved_together(servers, monkeypatch, admin):
    def broken(*args, **kwargs):
        raise RuntimeError

    monkeypatch.setattr(services, "record", broken, raising=False)
    with pytest.raises(RuntimeError):
        enqueue(admin, COLLECT, servers)
    assert not Job.objects.exists()


@pytest.mark.django_db
@pytest.mark.parametrize(("type_", "expected"), [("collect", 0), ("eol_import", 1)])
def test_a_collection_does_not_repeat_the_work_of_the_others(monkeypatch, type_, expected):
    """With 1,000 servers, it would read every installation after each one of them.

    The worker does it every 15 seconds. The jobs that are few go on at once: an import has steps.
    """
    called = []
    monkeypatch.setattr(services, "OFTEN", [lambda: called.append(1)])
    monkeypatch.setitem(services.HANDLERS, type_, lambda job: (Status.DONE, ""))
    server = Server.objects.create(name="web-1", address="192.0.2.1")
    Job.objects.create(type=type_, server=server if type_ == "collect" else None)
    assert run_next() and len(called) == expected
