"""An error on one component: the others are compared, and it is tried again later."""

from datetime import timedelta

import pytest
from django.db import OperationalError
from django.utils import timezone

from catalog.models import Component
from jobs import times
from jobs.models import Job
from jobs.services import AT_START, Interrupted, call_all, run_next
from matching import automatic, compare, included
from matching.models import CheckedVersion, Decision, Failure

from .nvd_files import cve
from .test_matching import (  # noqa: F401
    TOOL,
    cpe,
    data,
    decide,
    install,
    nvd,
    publish,
    show,
)
from .test_nvd_import import clock, imported, site  # noqa: F401

pytestmark = pytest.mark.django_db
TYPE = Job.Type.NVD_COMPARE
SECRET = "text of a server"
TEXT = "stopped by an error"


def test_the_retries_are_spaced():
    minutes = [times.retry_delay(tries) / timedelta(minutes=1) for tries in range(1, 8)]
    assert minutes == [5, 15, 60, 360, 1440, 1440, 1440]


def broken(function, name, error=ValueError):
    """The same function, that fails for one component."""

    def do(subject, *args):
        row = subject
        if isinstance(subject, int):
            row = Decision.objects.get(pk=subject)
        if getattr(row, "component", row).name == name:
            raise error(SECRET)
        return function(subject, *args)

    return do


@pytest.fixture
def worker(clock):  # noqa: F811
    """worker(minutes) is the worker during this time, that asks and runs every 15 seconds."""

    def do(minutes=1):
        first = Job.objects.order_by("-pk").values_list("pk", flat=True).first() or 0
        for _ in range(minutes * 4):
            clock.now += timedelta(seconds=15)
            call_all([compare.request])
            for _ in range(20):  # a loop would never end
                if not run_next():
                    break
            else:
                raise AssertionError("the same job is asked again without an end")
        return list(Job.objects.filter(type=TYPE, pk__gt=first).order_by("pk"))

    return do


@pytest.fixture
def two(data, install):  # noqa: F811
    """The first one, in the order of the keys, is the one that fails."""
    return install(name="broken"), install()


STEPS = [(automatic, "_evaluate"), (compare, "_compare"), (included, "_state")]


@pytest.mark.parametrize(("module", "step"), STEPS, ids=lambda value: str(value)[-20:])
def test_one_component_does_not_stop_the_others(
    two,
    worker,
    monkeypatch,
    show,  # noqa: F811
    decide,  # noqa: F811
    module,
    step,
    caplog,
):
    first, second = two
    first.component.includes = [["other", []]]
    first.component.save()
    decide(first, TOOL)
    decide(second, TOOL)
    if module is automatic:
        Decision.objects.all().delete()
    elif module is included:
        Decision.objects.update(included_state="former")
    CheckedVersion.objects.all().delete()
    real = getattr(module, step)
    monkeypatch.setattr(module, step, broken(real, "broken"))

    jobs = worker()
    assert len(jobs) == 1
    assert jobs[0].status == "done"
    assert [row["component"] for row in jobs[0].unknown] == ["broken"]
    assert SECRET not in f"{jobs[0].message} {jobs[0].unknown}"
    if module is automatic:  # it has several vendors: a person decides
        assert Decision.objects.filter(component=second.component).exclude(evaluated="").exists()
    else:
        assert CheckedVersion.objects.filter(component=second.component).exists()
    for page in show(first):
        assert TEXT in page and "None found" not in page and "Not checked" in page
    assert TEXT not in show(second)[1]
    assert "failed" in caplog.text

    # Corrected: nothing is left of it.
    monkeypatch.setattr(module, step, real)
    assert len(worker(5)) == 1
    assert not Failure.objects.exists()
    assert TEXT not in show(first)[1]
    assert Decision.objects.filter(component=first.component).exists()


def test_the_attempts_are_limited(two, worker, monkeypatch, clock):  # noqa: F811
    monkeypatch.setattr(automatic, "_evaluate", broken(automatic._evaluate, "broken"))
    assert len(worker(24)) == 3  # now, 5 minutes later, then 15 minutes later
    failure = Failure.objects.get()
    assert (failure.component.name, failure.tries) == ("broken", 3)
    clock.now = failure.next_try_at
    assert len(worker()) == 1 and Failure.objects.get().tries == 4


def test_new_data_is_compared_for_the_others(
    two,
    worker,
    monkeypatch,
    publish,  # noqa: F811
    show,  # noqa: F811
    decide,  # noqa: F811
):
    decide(two[1], TOOL)
    monkeypatch.setattr(automatic, "_evaluate", broken(automatic._evaluate, "broken"))
    worker()
    publish(cve("CVE-2026-0099", **nvd(cpe(versionEndExcluding="1.4"))))
    worker()
    assert "CVE-2026-0099" in show(two[1])[1]
    assert Failure.objects.get().tries == 1


@pytest.mark.parametrize("change", ["version", "detector", "start"])
def test_a_change_ends_the_wait(two, worker, monkeypatch, install, change):  # noqa: F811
    real = automatic._evaluate
    monkeypatch.setattr(automatic, "_evaluate", broken(real, "broken"))
    worker()
    monkeypatch.setattr(automatic, "_evaluate", real)
    assert not worker()
    if change == "version":
        install("1.3.0", name="broken")
    elif change == "detector":
        two[0].component.detectors.create(type="docker", target="example/other")
    else:
        call_all(AT_START)
    assert len(worker()) == 1 and not Failure.objects.exists()


@pytest.mark.parametrize("status", ["failed", "interrupted"])
def test_a_job_that_fails_as_a_whole_is_spaced_too(
    two,
    worker,
    monkeypatch,
    status,
    clock,  # noqa: F811
):
    """The database, for example: no component is at fault."""

    def fail(*args):
        raise OperationalError(SECRET)

    def interrupt(job, *args):  # see jobs.services.mark_interrupted
        Job.objects.filter(pk=job.pk).update(status="interrupted", finished_at=clock.now)
        raise Interrupted

    if status == "failed":
        monkeypatch.setattr(automatic, "_evaluate", fail)
    else:
        monkeypatch.setattr(compare, "_run", interrupt)
    jobs = worker(24)
    assert [job.status for job in jobs] == [status] * 3
    assert not Failure.objects.exists()


def test_the_request_survives_a_component_that_cannot_be_read(two, worker, monkeypatch):
    """The worker reads the state of each one before it asks for the job."""
    monkeypatch.setattr(automatic, "_state", broken(automatic._state, "broken"))
    assert len(worker()) == 1
    assert Failure.objects.get().component.name == "broken"
    assert Decision.objects.filter(component=two[1].component).exists()


def test_a_component_deleted_during_the_job_stops_nothing(two, worker, monkeypatch):
    real = automatic._evaluate_one

    def delete(job, component, *args):
        if component.name == "broken":
            Component.objects.get(pk=component.pk).delete()
        return real(job, component, *args)

    monkeypatch.setattr(automatic, "_evaluate_one", delete)
    [job] = worker()
    assert (job.status, job.unknown) == ("done", [])
    assert Decision.objects.filter(component=two[1].component).exists()
    assert not Failure.objects.exists()


def test_a_failure_that_was_not_tried_again_is_kept(two, worker, monkeypatch, clock):  # noqa: F811
    monkeypatch.setattr(automatic, "_evaluate", broken(automatic._evaluate, "broken"))
    worker()
    failure, real = Failure.objects.get(), compare._pending

    def late():  # the time of the next attempt comes after the list was made
        found = list(real())
        clock.now = failure.next_try_at + timedelta(seconds=1)
        return iter(found)

    monkeypatch.setattr(compare, "_pending", late)
    assert compare.run(Job(type=TYPE, status="running"))[0] == "done"
    assert Failure.objects.get().tries == 1


def test_an_old_failure_with_nothing_left_to_compare_is_forgotten(two, worker, show, clock):  # noqa: F811
    """Else its page would say for ever that an error stopped it."""
    worker()
    Failure.objects.create(component=two[1].component, tries=1, state="", next_try_at=clock.now)
    assert TEXT in show(two[1])[1]
    assert len(worker()) == 1
    assert not Failure.objects.exists() and TEXT not in show(two[1])[1]


def test_something_new_starts_the_count_again(two, worker, monkeypatch, install):  # noqa: F811
    monkeypatch.setattr(automatic, "_evaluate", broken(automatic._evaluate, "broken"))
    worker(8)
    assert Failure.objects.get().tries == 2
    install("1.3.0", name="broken")
    worker()
    assert Failure.objects.get().tries == 1


def test_the_database_fails_then_the_pages_say_it(two, worker, monkeypatch, show, clock):  # noqa: F811
    """Not "in a few minutes": nothing is tried before the end of the wait, one hour at most."""

    def fail(*args):
        raise OperationalError(SECRET)

    real = automatic._evaluate
    monkeypatch.setattr(automatic, "_evaluate", fail)
    assert len(worker(5 * 60)) in (6, 7)  # 0, 5, 20 and 80 minutes, then once an hour
    monkeypatch.setattr(automatic, "_evaluate", real)
    for page in show(two[1]):
        assert TEXT in page and "in a few minutes" not in page
    assert not worker()
    call_all(AT_START)  # it asks for the job at once
    assert Job.objects.filter(type=TYPE, status="queued").count() == 1
    worker()
    assert TEXT not in show(two[1])[1]


def test_the_cause_stays_beside_the_former_results(two, worker, monkeypatch, decide, show):  # noqa: F811
    """A version already compared, then an error."""
    decide(two[1], TOOL)
    worker()
    assert TEXT not in show(two[1])[1]
    Decision.objects.filter(component=two[1].component).update(decided_at=timezone.now())
    monkeypatch.setattr(compare, "_compare", broken(compare._compare, "tool"))
    worker()
    assert TEXT in show(two[1])[1]


def test_the_pages_of_the_products_say_it(two, worker, monkeypatch, admin_client):
    monkeypatch.setattr(automatic, "_evaluate", broken(automatic._evaluate, "broken"))
    worker()
    page = admin_client.get("/cves/products/").content.decode()
    assert page.count(TEXT) == 1
    for row, number in zip(two, (1, 0), strict=True):
        page = admin_client.get(f"/cves/products/{row.component_id}/").content.decode()
        assert page.count(TEXT) == number
