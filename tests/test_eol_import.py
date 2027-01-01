import json
from datetime import UTC, datetime, timedelta

import pytest
from django.utils import timezone

from audit.models import AuditEntry
from catalog.models import Component
from config.crypto import encrypt
from config_store.internet import InternetError, Proxy
from config_store.models import OutboundProxy
from inventory.models import Server
from jobs.models import Job
from jobs.services import enqueue_alone, run_next
from lifecycle import importer
from lifecycle.models import Cycle, Import, Product, ProductMatch

from .https_server import HTTPSServer, write_certificate
from .test_eol_feed import CYCLE, FEED, PRODUCT, RECORDED

pytestmark = pytest.mark.django_db
STATUS = Job.Status


def feed(*names, day=27, **fields):
    rows = [PRODUCT | {"name": name} | fields.get(name.replace("-", "_"), {}) for name in names]
    generated = f"2026-12-{day}T00:00:00+00:00"
    return FEED | {"generated_at": generated, "total": len(rows), "result": rows}


@pytest.fixture
def site(monkeypatch):
    """Answers of the site, one per import. An exception is raised instead."""
    answers, calls = [], []

    def fake(host, path, proxy, **limits):
        calls.append((host, path, proxy, limits))
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, bytes) else json.dumps(answer).encode()

    monkeypatch.setattr(importer, "download", fake)
    answers_and_calls = type("Site", (), {"answers": answers, "calls": calls})
    return answers_and_calls


def do_import(site, answer):
    site.answers.append(answer)
    assert enqueue_alone(None, Job.Type.EOL_IMPORT)
    assert run_next()
    return Job.objects.first()


def state():
    products = Product.objects.order_by("name").values_list("name", "label", "confirmed_at")
    return list(products), list(Cycle.objects.values_list("pk", "product__name", "name"))


def test_recorded_answer(site):
    job = do_import(site, RECORDED)
    assert (job.status, job.unknown) == (STATUS.DONE, [])
    assert job.message.startswith("Products: 57, cycles: ")
    cycles = Product.objects.get(name="postgresql").cycles.all()
    assert str(cycles.get(name="16").eol_date) == "2028-11-09"
    assert cycles.get(name="16").latest.startswith("16.") and cycles.get(name="16").latest_date
    assert Import.objects.get().generated_at == datetime(2026, 12, 27, 0, 7, 44, tzinfo=UTC)


def test_request_is_the_same_whatever_is_installed(site):
    """The whole list is asked for: the site never learns which products are used."""
    do_import(site, feed("app"))
    component = Component.objects.create(name="private-name")
    Server.objects.create(name="web-1", address="192.0.2.1")
    ProductMatch.objects.create(component=component, product=Product.objects.get())
    do_import(site, feed("app"))
    first, second = site.calls
    assert first == second
    assert first[:3] == ("endoflife.date", "/api/v1/products/full", None)
    assert first[3] == {"max_bytes": 20_000_000, "seconds": 60}


def test_import_again(site):
    do_import(site, feed("app"))
    component = Component.objects.create(name="app")
    match = ProductMatch.objects.create(component=component, product=Product.objects.get())
    changed = {"label": "New", "releases": [CYCLE | {"name": "3", "eolFrom": None}]}
    assert do_import(site, feed("app", "b", app=changed)).status == STATUS.DONE
    app = Product.objects.get(name="app")
    assert app.label == "New" and [str(c) for c in app.cycles.all()] == ["3"]
    match.refresh_from_db()
    assert match.product == app and Product.objects.count() == 2


@pytest.mark.parametrize(
    "answer",
    [
        InternetError("The site did not answer in time."),
        b"<html>",
        json.dumps(feed("app", "b", "c")).encode()[:-20],
        feed("app", "b", "c") | {"total": 4},
        feed("app", "b", "c", day=20),
        feed("app"),
        feed("app", "b", "c", b={"label": ""}, c={"label": ""}),
    ],
    ids=["timeout", "html", "truncated", "incomplete", "older", "half empty", "mostly wrong"],
)
def test_failure_keeps_the_former_dates(site, answer):
    do_import(site, feed("app", "b", "c"))
    before, date = state(), Import.objects.get().succeeded_at
    job = do_import(site, answer)
    assert job.status == STATUS.FAILED and "The former dates are kept." in job.message
    assert state() == before and Import.objects.get().succeeded_at == date
    assert not Product.objects.exclude(problem="").exists()


def test_failed_first_import_saves_nothing(site):
    assert do_import(site, InternetError("x")).status == STATUS.FAILED
    assert state() == ([], []) and not Import.objects.exists()


def test_partial_import_keeps_the_dates_of_the_other_products(site):
    do_import(site, feed("app", "b", "c", "d"))
    former = Product.objects.get(name="b").confirmed_at
    # `b` cannot be read and `c` is not there any more.
    job = do_import(site, feed("app", "b", "d", b={"releases": [{"name": "9"}]}))
    assert job.status == STATUS.DONE and "Products not updated: 2." in job.message
    assert [item["component"] for item in job.unknown] == ["b", "c"]
    for name, problem in (("b", "invalid"), ("c", "missing")):
        product = Product.objects.get(name=name)
        assert (product.problem, product.confirmed_at) == (problem, former)
        assert [str(cycle) for cycle in product.cycles.all()] == ["2"]
    assert Product.objects.get(name="app").confirmed_at > former
    # Then everything is back.
    do_import(site, feed("app", "b", "c", "d"))
    assert not Product.objects.exclude(problem="").exists()


def test_interrupted_job_saves_nothing(site, monkeypatch):
    def late(body, now):
        Job.objects.update(status=STATUS.INTERRUPTED)
        return original(body, now)

    original = importer.parse
    monkeypatch.setattr(importer, "parse", late)
    assert do_import(site, feed("app")).status == STATUS.INTERRUPTED
    assert not Product.objects.exists()


def test_proxy_is_used_and_its_password_never_shown(site, caplog):
    OutboundProxy.objects.create(
        address="http://proxy.example.com:3128",
        username="bob",
        encrypted_password=encrypt("s3cret-word"),
    )
    job = do_import(site, InternetError("The proxy could not be reached."))
    assert site.calls[0][2] == Proxy("proxy.example.com", 3128, "bob", "s3cret-word")
    logged = [entry.details for entry in AuditEntry.objects.all()]
    assert "s3cret-word" not in f"{job.message} {job.unknown} {caplog.text} {logged}"


def test_unusable_proxy_password_is_a_failure(site):
    """Never a direct access instead."""
    OutboundProxy.objects.create(
        address="http://proxy.example.com:3128", username="bob", encrypted_password="x"
    )
    job = do_import(site, feed("app"))
    assert job.status == STATUS.FAILED and "password of the proxy" in job.message
    assert not site.calls


def test_only_one_import_at_a_time(admin):
    assert enqueue_alone(admin, Job.Type.EOL_IMPORT)
    assert not enqueue_alone(admin, Job.Type.EOL_IMPORT)
    entry = AuditEntry.objects.exclude(object_type="user").get()
    assert (entry.author_name, entry.action) == ("alice", "EOL import requested")


def test_restart_of_an_import(admin_client):
    job = Job.objects.create(type=Job.Type.EOL_IMPORT, status=STATUS.FAILED)
    admin_client.post(f"/jobs/{job.pk}/restart/")
    assert Job.objects.filter(type=Job.Type.EOL_IMPORT, status=STATUS.QUEUED).count() == 1
    entry = AuditEntry.objects.exclude(object_type="user").get()
    assert (entry.action, entry.details) == ("job restarted", {"job": job.pk})
    assert b"EOL import" in admin_client.get("/jobs/").content


def test_whole_path_with_a_real_connection(tmp_path, monkeypatch):
    certificate = write_certificate(tmp_path / "site.pem", "127.0.0.1")
    monkeypatch.setenv("SSL_CERT_FILE", str(certificate))
    head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(RECORDED)}\r\n\r\n".encode()
    server = HTTPSServer(certificate, [head + RECORDED])
    original = importer.download
    monkeypatch.setattr(importer, "HOST", "127.0.0.1")
    monkeypatch.setattr(
        importer, "download", lambda *args, **limits: original(*args, port=server.port, **limits)
    )
    enqueue_alone(None, Job.Type.EOL_IMPORT)
    assert run_next() and Job.objects.get().status == STATUS.DONE
    server.close()
    assert (
        Product.objects.count() == 57
        and timezone.now() - timedelta(minutes=1) < Import.objects.get().succeeded_at
    )
