"""Import of the databases, then vulnerabilities of the servers. Everything is fictional."""

import json
from datetime import timedelta
from email.utils import format_datetime

import pytest
from django.utils import timezone

from audit.models import AuditEntry
from catalog.commands import limited
from catalog.kernel import COMMAND, PACKAGES
from catalog.origins import APT_SOURCES, apt_command
from collect.models import Installation
from config.crypto import encrypt
from config_store.internet import InternetError, Response
from config_store.models import OutboundProxy
from jobs.models import Job
from jobs.services import enqueue_alone, run_next
from vulns import importer
from vulns.models import Advisories, CheckedPackage, Finding, Source
from vulns.rules import RULES
from vulns.services import compare_outdated
from vulns.sources import DATABASES

from .test_collect import component, dpkg, run  # noqa: F401
from .test_origins import FILES, MAIN, VENDOR, table
from .test_vuln_feeds import advisory, archive, debian, status

pytestmark = pytest.mark.django_db
STATUS = Job.Status


def base(*, tool=None, size=20, releases=("trixie",)):
    """Debian database: a package named tool, and others to give it a size."""
    data = {}
    for number in range(size):
        found = {release: status() for release in releases}
        data |= debian(f"other-{number}", CVE_2026_0999=found)
    for name, value in (tool or {}).items():
        data |= {"tool": data.get("tool", {}) | debian(**{name: {"trixie": value}})["tool"]}
    return json.dumps(data).encode()


@pytest.fixture(autouse=True)
def small(monkeypatch):
    monkeypatch.setattr(importer, "MIN_ENTRIES", 10)


@pytest.fixture
def sites(monkeypatch):
    """Answers of the sites, by path. An exception is raised instead."""
    answers, calls = {}, []
    moment = {"now": timezone.now()}

    def fake(host, path, proxy, **limits):
        calls.append((host, path, proxy))
        answer = answers.get(path, InternetError("The site could not be reached."))
        if isinstance(answer, Exception):
            raise answer
        return Response(answer, format_datetime(moment["now"]))

    monkeypatch.setattr(importer, "fetch", fake)
    for database in DATABASES[1:]:
        systems = {
            "redhat": "Red Hat:enterprise_linux:9",
            "rocky": "Rocky Linux:9",
            "almalinux": "AlmaLinux:9",
        }
        rows = [
            advisory("CVE-2026-0999", package=f"other-{n}", ecosystem=systems[database.key])
            for n in range(20)
        ]
        answers[database.path] = archive(*rows)

    def do(body, now=None):
        answers[DATABASES[0].path] = body
        moment["now"] = now or timezone.now()
        assert enqueue_alone(None, Job.Type.CVE_IMPORT)
        assert run_next()
        return Job.objects.first()

    do.calls, do.answers = calls, answers
    return do


def checked(version="1.0-1", package="tool"):
    """A package already seen on a server."""
    return CheckedPackage.objects.create(
        release="debian:trixie", package=package, version=version, seen_at=timezone.now()
    )


def opened(package):
    return sorted(package.findings.filter(closed_at=None).values_list("cve", flat=True))


# Import


def test_import(sites):
    package = checked()
    job = sites(base(tool={"CVE_2026_0001": status(), "CVE_2026_0002": status("open", None)}))
    assert job.status == STATUS.DONE
    assert "Debian: 22 entries." in job.message and "AlmaLinux: 20 entries." in job.message
    assert opened(package) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert Source.objects.count() == 4


def test_requests_tell_nothing_about_the_servers(sites):
    sites(base())
    checked(package="secret-name")
    component("private-name", "private-package")
    sites(base())
    first, second = sites.calls[:4], sites.calls[4:]
    assert first == second == [(d.host, d.path, None) for d in DATABASES]


def test_findings_are_closed_and_open_again(sites):
    package = checked()
    sites(base(tool={"CVE_2026_0001": status()}))
    sites(base(tool={"CVE_2026_0001": status(fixed="0")}))
    assert opened(package) == []
    closed = Finding.objects.get()
    assert closed.closed_at
    sites(base(tool={"CVE_2026_0001": status()}))
    assert opened(package) == ["CVE-2026-0001"]
    assert Finding.objects.count() == 2  # the former period is kept


def test_a_fix_that_is_published_changes_the_finding(sites):
    package = checked()
    sites(base(tool={"CVE_2026_0001": status("open", None)}))
    first = package.findings.get()
    sites(base(tool={"CVE_2026_0001": status()}))
    second = package.findings.get()
    assert (first.pk, first.opened_at) == (second.pk, second.opened_at)
    assert (second.kind, second.fixed_version) == ("fixed", "1.0-2")


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (InternetError("The site did not answer in time."), "did not answer"),
        (b"<html>", "JSON"),
        (base()[:-10], "JSON"),
        (b"{}", "format"),
        (base(size=10), "much smaller"),
        (base(size=5), "almost empty"),
    ],
    ids=["timeout", "html", "truncated", "empty", "half", "tiny"],
)
def test_failure_closes_nothing(sites, answer, message):
    package = checked()
    sites(base(tool={"CVE_2026_0001": status()}, size=20))
    before = list(Advisories.objects.order_by("pk").values()), Source.objects.get(key="debian")
    job = sites(answer)
    assert job.status == STATUS.FAILED
    assert message in job.message and "no CVE was closed" in job.message
    source = Source.objects.get(key="debian")
    assert source.imported_at == before[1].imported_at and message in source.failure
    kept = Advisories.objects.filter(release="debian:trixie")
    assert kept.count() == 21
    assert opened(package) == ["CVE-2026-0001"]
    # The other databases were imported all the same.
    assert "Rocky Linux: 20 entries." in job.message


def test_smaller_osv_database_is_refused_too(sites):
    sites(base())
    rocky = DATABASES[2]
    rows = [advisory("CVE-2026-0999", package=f"other-{n}") for n in range(9)]
    sites.answers[rocky.path] = archive(*rows)
    before = Source.objects.get(key="rocky")
    job = sites(base())
    assert job.status == STATUS.FAILED and "Rocky Linux: The database is" in job.message
    assert Source.objects.get(key="rocky").imported_at == before.imported_at


def test_older_database_is_refused(sites):
    now = timezone.now()
    sites(base(), now)
    job = sites(base(), now - timedelta(days=1))
    assert job.status == STATUS.FAILED and "older" in job.message


@pytest.mark.parametrize("date", ["", "today", "Sun, 27 Dec 2099 11:00:00 GMT"])
def test_database_without_a_valid_date_is_refused(sites, monkeypatch, date):
    monkeypatch.setattr(importer, "fetch", lambda *args, **limits: Response(base(), date))
    assert enqueue_alone(None, Job.Type.CVE_IMPORT) and run_next()
    assert "publication date" in Job.objects.first().message
    assert not Advisories.objects.exists()


def test_unreadable_package_keeps_its_findings(sites):
    package = checked()
    sites(base(tool={"CVE_2026_0001": status()}, size=40))
    sites(base(tool={"CVE_2026_0001": status("new")}, size=40))
    package.refresh_from_db()
    assert "could not be read" in package.reason and opened(package) == ["CVE-2026-0001"]


def test_release_that_disappears_is_not_checked(sites):
    package = checked()
    sites(base(tool={"CVE_2026_0001": status()}, releases=("trixie", "forky"), size=20))
    sites(base(releases=("forky",), size=40))
    package.refresh_from_db()
    assert "not in the database" in package.reason and opened(package) == ["CVE-2026-0001"]


def test_only_one_import_at_a_time(admin_client):
    for _ in range(2):
        response = admin_client.post("/cves/data/import/", follow=True)
    assert b"already queued or running" in response.content
    assert Job.objects.filter(type=Job.Type.CVE_IMPORT).count() == 1
    assert AuditEntry.objects.filter(action="CVE import requested").count() == 1


def test_interrupted_job_saves_nothing(sites, monkeypatch):
    def late(body):
        Job.objects.update(status=STATUS.INTERRUPTED)
        return parse(body)

    parse = DATABASES[0].parse
    slow = [type(d)(**vars(d) | {"parse": late}) for d in DATABASES]
    monkeypatch.setattr(importer, "DATABASES", slow)
    assert sites(base()).status == STATUS.INTERRUPTED
    assert not Source.objects.exists() and not Advisories.objects.exists()


def test_unusable_proxy_password(sites):
    OutboundProxy.objects.create(address="http://proxy.example.com:3128", username="bob")
    OutboundProxy.objects.update(encrypted_password=encrypt("fictional-password")[:-4] + "xxxx")
    job = sites(base())
    assert job.status == STATUS.FAILED and sites.calls == []
    assert Source.objects.get(key="debian").failure


# Collection and pages


def replies(version="1.0-1", source=MAIN, kernel=None):
    found = dpkg(tool=version)
    policy = table("tool", version, (version, source))
    return found | {
        limited(APT_SOURCES): (0, FILES.replace("trixie", "bookworm").encode()),
        limited(apt_command(["tool", *PACKAGES])): (
            0,
            policy.replace("trixie", "bookworm").encode(),
        ),
        limited(COMMAND): (0, (kernel or "").encode()),
    }


def bookworm(**tool):
    return base(tool=tool).replace(b"trixie", b"bookworm")


@pytest.fixture
def former_rules(run, sites):  # noqa: F811
    """A vulnerable version, that the former rules did not report."""
    sites(bookworm(CVE_2026_0001=status(fixed="1.0-0"), CVE_2026_0002=status(fixed="0.9-1")))
    component("tool", "tool")
    run(replies("1.0-0~deb13u1"))
    package = CheckedPackage.objects.get()
    package.findings.all().delete()
    values = {"cve": "CVE-2026-0002", "kind": "fixed", "is_minor": False}
    package.findings.create(**values, opened_at=timezone.now())
    CheckedPackage.objects.update(rules=1)
    return package


def test_results_of_former_rules_are_compared_again(former_rules):
    CheckedPackage.objects.update(seen_at=timezone.now() - timedelta(days=90))
    compare_outdated()
    former_rules.refresh_from_db()
    assert former_rules.rules == RULES
    assert opened(former_rules) == ["CVE-2026-0001"]
    assert Finding.objects.get(cve="CVE-2026-0002").closed_at


def test_results_of_former_rules_never_say_that_nothing_is_known(former_rules, admin_client):
    former_rules.findings.all().delete()
    url = f"/servers/{Installation.objects.get().server_id}/"
    page = admin_client.get(url).content.decode()
    assert "The rules changed" in page and "No known CVE" not in page
    compare_outdated()
    page = admin_client.get(url).content.decode()
    assert "The rules changed" not in page and "1 fixed by an update" in page


def test_collection_applies_the_new_rules(former_rules, run):  # noqa: F811
    run(replies("1.0-0~deb13u1"))
    assert opened(former_rules) == ["CVE-2026-0001"]


def test_unreadable_data_closes_nothing_with_new_rules(former_rules):
    Advisories.objects.filter(package="tool").update(entries=None)
    compare_outdated()
    assert opened(former_rules) == ["CVE-2026-0002"]


def test_rows_of_a_former_version_are_outdated(db):
    package = checked()
    package.refresh_from_db()
    assert package.rules == 1 != RULES


def test_from_the_collection_to_the_page(run, sites, admin_client):  # noqa: F811
    sites(bookworm(CVE_2026_0001=status(), CVE_2026_0002=status("open", None)))
    component("tool", "tool")
    run(replies("1.0-1"))
    assert "1 fixed by an update" in run.page and "1 without a fix" in run.page
    row = Installation.objects.get(ended_at=None)
    page = admin_client.get(f"/installations/{row.pk}/cves/").content.decode()
    assert "CVE-2026-0001" in page and "1.0-2" in page
    assert "Show the 1 CVE without a fix" in page
    # The update of Debian fixes the first one: it is not displayed any more.
    run(replies("1.0-2"))
    assert "fixed by an update" not in run.page and "1 without a fix" in run.page


def test_package_of_another_repository_is_not_checked(run, sites):  # noqa: F811
    sites(bookworm(CVE_2026_0001=status()))
    component("tool", "tool")
    run(replies("1.0-1", VENDOR))
    assert "<strong>Not checked</strong>" in run.page and "No known CVE" not in run.page
    assert not CheckedPackage.objects.exists()


def test_before_the_first_import(run, db):  # noqa: F811
    component("tool", "tool")
    run(replies())
    assert "never imported" in run.page and "No known CVE" not in run.page


def test_package_without_vulnerability(run, sites):  # noqa: F811
    sites(bookworm())
    component("tool", "tool")
    run(replies())
    assert "No known CVE" in run.page and "0 CVE" not in run.page


def test_old_data_does_not_say_that_nothing_is_known(run, sites, admin_client):  # noqa: F811
    sites(bookworm())
    component("tool", "tool")
    run(replies())
    CheckedPackage.objects.update(dated_at=timezone.now() - timedelta(days=31))
    server = Installation.objects.first().server
    page = admin_client.get(f"/servers/{server.pk}/").content.decode()
    assert "No known CVE" not in page and "more than 30 days old" in page


def test_kernel_without_a_certain_link_is_not_checked(run, sites):  # noqa: F811
    sites(base(tool={}).replace(b"other-0", b"linux").replace(b"trixie", b"bookworm"))
    component("tool", "tool")
    pattern = r"Debian (\S+)"
    component("linux_kernel", {"type": "command", "target": "uname -v", "pattern": pattern})
    uname = "6.12.10-amd64\n#1 SMP Debian 6.12.10-1 (2026-01-02)\n"
    answers = replies(kernel=uname)
    answers[limited("uname -v")] = (0, uname.splitlines()[1].encode())
    run(answers)
    row = Installation.objects.get(component__name="linux_kernel")
    assert row.version == "6.12.10-1" and row.source_package == ""
    assert "not linked with certainty" in run.page


def test_page_of_the_databases(admin_client, sites):
    page = admin_client.get("/cves/data/").content.decode()
    assert page.count("Never imported") == 4
    sites(base())
    sites(InternetError("The site did not answer in time."))
    page = admin_client.get("/cves/data/").content.decode()
    assert "failed: The site did not answer in time." in page and "Never imported" not in page
    Source.objects.update(published_at=timezone.now() - timedelta(days=31))
    page = admin_client.get("/cves/data/").content.decode()
    assert page.count("More than 7 days old") == 4 and "After 30 days" in page


def test_ended_installation_has_no_page(run, sites, admin_client):  # noqa: F811
    component("tool", "tool")
    run(replies())
    row = Installation.objects.get()
    Installation.objects.update(ended_at=timezone.now())
    assert admin_client.get(f"/installations/{row.pk}/cves/").status_code == 404
