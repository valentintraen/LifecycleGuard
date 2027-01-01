"""Every page, for each role, on a phone and on a computer, in both themes."""

from urllib.parse import urlsplit

import pytest
from django.shortcuts import redirect
from django.urls import include, path, reverse
from playwright.sync_api import Error

from accounts.access import requires
from accounts.models import User
from accounts.roles import Role
from api.models import Token
from catalog.models import Component
from collect.models import Installation, Pin, PinReading
from discovery.models import SourceReading, Suggestion
from exemptions.models import Exemption
from inventory.models import Server, SSHProfile, Tag
from jobs.models import Job
from lifecycle.models import ManualDate, Product, ProductMatch
from matching.models import CheckedVersion, Choice, Decision, Result
from notify.models import Contact
from nvd.models import Vulnerability
from scores.models import Epss, EpssFile
from vulns.models import CheckedPackage

from ..conftest import HOST_KEY
from ..test_exemptions import mark  # noqa: F401
from ..test_nvd_import import imported, site  # noqa: F401
from ..test_permissions import ACCESS

LONG = "averylongnamewithoutanyspaceorhyphenthataphonecannotdisplayononeline"
TEXT = "A long sentence that says why something could not be determined on this server. " * 3
LABELS = {
    "eoas": "Active Support or Full Support Phase",
    "eol": "Security Support or Maintenance Phase",
    "eoes": "Extended Life Cycle Support Add-On (Commercial)",
}
KEY = f"{HOST_KEY.get_name()} {HOST_KEY.get_base64()}"
PHONE, COMPUTER = 360, 1280


@pytest.fixture
def args(imported, make_user, clock, mark):  # noqa: F811
    """{kind of object: its key}, with long values everywhere."""
    now = clock.now
    target = make_user("target-" + LONG[:60])
    tag = Tag.objects.create(name=LONG)
    profile = SSHProfile.objects.create(name=LONG, username="guard")
    values = {"address": f"{LONG[:50]}.example.com", "profile": profile, "notes": f"{TEXT}{LONG}"}
    server = Server.objects.create(name=LONG, host_key=KEY, pending_host_key=KEY, **values)
    server.tags.add(tag)
    component = Component.objects.create(name=LONG, includes=[["example / " + LONG, [LONG]]])
    component.detectors.create(type="command", target=f"{LONG} --version", pattern="(.+)")
    product = Product.objects.create(name=LONG, label=TEXT[:90], labels=LABELS, confirmed_at=now)
    dates = {"eoas_date": "2026-01-01", "eol_date": "2027-01-01", "eoes_date": "2030-01-01"}
    product.cycles.create(name="1.2", is_eol=False, release_date="2020-01-01", **dates)
    ProductMatch.objects.create(component=component, product=product, reason=TEXT[:90])
    seen = {"component": component, "first_seen": now, "last_seen": now}
    names = {"name": f"{LONG}/{LONG}", "version": "1.2.0", "full_version": f"1.2.0-{LONG}"}
    row = Installation.objects.create(server=server, origin="docker", **seen, **names)
    old = names | {"version": "1.1.0", "full_version": f"1.1.0-{LONG}"}
    Installation.objects.create(server=server, origin="docker", ended_at=now, **seen, **old)
    unknown = [{"component": LONG, "reason": TEXT}]
    job = {"type": "collect", "server": server, "message": TEXT, "unknown": unknown}
    Job.objects.create(status="done", started_at=now, finished_at=now, **job)
    failed = Job.objects.create(status="failed", **job)
    decision = Decision.objects.create(component=component, decided_at=now, detectors="x")
    Choice.objects.create(decision=decision, vendor=LONG, product=LONG)
    checked = CheckedVersion.objects.create(
        component=component,
        version="1.2.0",
        is_partial=False,
        serial=0,
        rules=0,
        decided_at=now,
        compared_at=now,
    )
    for number, kind in enumerate(("affected", "author", "review")):
        values = {"cve": f"CVE-2026-001{number}", "kind": kind, "reason": TEXT[:200]}
        Result.objects.create(checked=checked, opened_at=now, **values)
    closed = {"cve": "CVE-2026-0013", "kind": "affected", "closing_reason": TEXT[:200]}
    Result.objects.create(checked=checked, opened_at=now, closed_at=now, **closed)
    # One CVE is marked, another one was.
    for cve in ("CVE-2026-0011", "CVE-2026-0012"):
        assert mark(row, cve, reason=TEXT + LONG)[1].status_code == 302
    Exemption.objects.filter(cve="CVE-2026-0012").update(closed_at=now, closing_reason=TEXT[:200])
    # A package of a distribution, with each kind of result.
    other = Server.objects.create(name=f"other{LONG}", address="192.0.2.1", release="debian:trixie")
    package = names | {"source_package": LONG, "source_version": LONG, "provider": "distribution"}
    package = other.installations.create(origin="package", **seen, **package)
    key = {"release": other.release, "package": LONG, "version": LONG}
    found = CheckedPackage.objects.create(seen_at=now, imported_at=now, dated_at=now, **key)
    for number, kind in enumerate(("fixed", "open", "undetermined", "open")):
        values = {"cve": f"CVE-2026-002{number}", "kind": kind, "fixed_version": LONG}
        found.findings.create(opened_at=now, is_minor=number == 3, **values)
    # Scores: every priority, and a CVE without a score.
    file = {"model": LONG[:40], "published_at": now, "imported_at": now, "entries": 1}
    EpssFile.objects.create(failed_at=now, failure=TEXT[:300], **file)
    levels = {"0010": (0.5, 0.99), "0020": (0.01, 0.96), "0021": (0.01, 0.8), "0022": (0, 0)}
    for number, (score, percentile) in levels.items():
        Epss.objects.create(cve=f"CVE-2026-{number}", score=score, percentile=percentile)
    # Versions entered by a person, without a product.
    unknown = Component.objects.create(name=f"unknown{LONG}")
    PinReading.objects.create(server=server, state="failed", reason=TEXT[:200], checked_at=now)
    PinReading.objects.create(server=other, state="read", checked_at=now, read_at=now)
    for pin in (f"version 1.2.0-{LONG}", "version 9", f"release o={LONG}"):
        Pin.objects.create(server=other, package=names["name"], pin=pin, file=LONG)
    token = Token.objects.create(name=LONG, created_by=LONG, start="lcg_abcd", expires_on=now)
    contact = Contact.objects.create(name=LONG, place=f"{LONG}.example.com")
    values = {
        "is_limited": True,
        "frequency": "week",
        "time_zone": "America/Argentina/Buenos_Aires",
    }
    notification = contact.notifications.create(name=LONG, template="cve", **values)
    notification.tags.add(tag)
    contact.deliveries.create(
        notification=notification, is_test=True, title=LONG, text=TEXT + LONG, state="failed"
    )
    date = {
        "eol_date": "2030-01-01",
        "origin": f"https://{LONG}.example.com",
        "author": LONG,
        "entered_at": now,
    }
    ManualDate.objects.create(component=unknown, version=LONG, **date)
    suggestion = Suggestion.objects.create(kind="service", name=LONG[:100])
    seen = {"server": server, "version": LONG[:100], "seen_at": now}
    suggestion.sightings.create(services=[LONG[:100]], ports=["tcp/8443", "udp/53"], **seen)
    ignored = Suggestion.objects.create(kind="image", name=f"{LONG}/x"[:200], ignored_at=now)
    ignored.sightings.create(**seen)
    reading = {"checked_at": now, "read_at": now, "reason": TEXT[:300], "others": ["tcp/8080"]}
    SourceReading.objects.create(server=server, source="ports", **reading)
    Job.objects.create(type="discover", status="failed", server=server, message=TEXT)
    return {
        "user": target.pk,
        "suggestion": suggestion.pk,
        "tag": tag.pk,
        "profile": profile.pk,
        "server": server.pk,
        "component": component.pk,
        "cve": "CVE-2026-0010",
        "software": component.pk,
        "eol": component.pk,
        "nvdproduct": component.pk,
        "installation": row.pk,
        "job": failed.pk,
        "exemption": Exemption.objects.get(cve="CVE-2026-0011").pk,
        "schedule": Job.Type.COLLECT,
        "contact": contact.pk,
        "notification": notification.pk,
        "token": token.pk,
        "more": [
            reverse("server_detail", args=[other.pk]),
            reverse("installation_cves", args=[package.pk]),
            reverse("eol_match", args=[unknown.pk]),
            *(
                f"{reverse(name)}?server={key}"
                for name in ("dashboard_server", "dashboard_history", "dashboard_pins")
                for key in (server.pk, other.pk)
            ),
            reverse("dashboard_places") + "?status=removed",
            reverse("calendar") + "?months=0&ended=yes",
            reverse("suggestion_list") + "?state=ignored",
        ],
    }


def url_of(name, args):
    kind = name.partition("_")[0]
    query = "?cve=CVE-2026-0010" if name == "installation_mark" else ""
    try:
        return reverse(name) + query
    except Exception:  # it needs an object
        key = "cve" if name == "notification_create" else args[kind]
        return reverse(name, args=[key]) + query


SIZES = """() => {
  const page = document.documentElement;
  const wide = [...document.querySelectorAll('.table')].filter(e => e.scrollWidth > e.clientWidth);
  return [page.scrollWidth - page.clientWidth, wide.length];
}"""


# Not a page: an action, or the login that a user who is logged in never sees.
ACTIONS = {
    "system_backup",  # only a redirect
    "backup_run",
    "user_anonymize",
    "user_export",
    "collect_many",
    "cve_import",
    "dashboard_export",
    "eol_automatic",
    "eol_confirm",
    "eol_date_delete",
    "eol_import",
    "health",
    "job_restart",
    "login",
    "logout",
    "nvdproduct_automatic",
    "schedule_run",
    "score_import",
    "server_approve",
    "server_collect",
    "server_test",
    "suggestion_ignore",
    "set_language",
    "set_theme",
    "user_unlock",
    "contact_test",
    "notification_test",
    "webhook_send",
}
# What each kind of table displays: without it, a table is not measured.
TABLES = [
    "Not concerned: 1",
    "Former decisions: 1",
    "Closed: 1",
    "To review: 1",
    "Fixed by an update: 1",
    "Undetermined: 1",
    "Unimportant: 1",
    "Versions entered by a person",
    "History",
    "P1 urgent: 1",
    "P2 high: 1",
    "generated by Empirical Security",
    "Waiting for your decision",
    "Where it is installed: 2",
    "Never collected",
    "What to do",
    "Servers concerned: 1",
    "Servers to look at first",
    "Versions over time",
    "Timeline",
    "Not followed",
    "Still installed",
    "Not counted: no longer installed",
    "Some software can be missing from this list",
    "Ports that no service displayed here explains",
]


def too_wide(page):
    found = []
    page.wait_for_load_state()  # a click does not wait for the style of the next page
    page.evaluate("() => document.querySelectorAll('details').forEach(e => e.open = true)")
    for theme in ("light", "dark"):
        page.emulate_media(color_scheme=theme)
        for width in (PHONE, COMPUTER):
            page.set_viewport_size({"width": width, "height": 800})
            extra, tables = page.evaluate(SIZES)
            if extra > 0 or (width == PHONE and tables):
                found.append((page.url, theme, width, extra, tables))
    return found


@pytest.mark.parametrize("role", [Role.VIEWER, Role.MANAGER, Role.ADMIN])
def test_no_page_scrolls_sideways(person, args, role):
    visitor, problems, texts = person(role, name=LONG), [], []
    urls = [url_of(name, args) for name in ACCESS if role in ACCESS[name] and name not in ACTIONS]
    urls += [
        url
        for url in args["more"]
        if role == Role.ADMIN or not url.startswith(("/eol/", "/suggestions/"))
    ]
    for url in urls:
        assert visitor.page.goto(url).status == 200, url
        assert urlsplit(visitor.page.url).path == urlsplit(url).path  # not sent to another page
        problems += too_wide(visitor.page)
        texts.append(visitor.text())
    assert problems == []
    if role == Role.ADMIN:
        assert [name for name in TABLES if not any(name in text for text in texts)] == []


@pytest.mark.parametrize("language", ["fr", "es"])
def test_no_page_scrolls_sideways_in_another_language(person, args, language):
    """The texts are longer than in English."""
    visitor, problems = person(Role.ADMIN, name=LONG), []
    User.objects.filter(username=LONG).update(language=language)
    for name in ACCESS:
        if name not in ACTIONS:
            assert visitor.page.goto(url_of(name, args)).status == 200
            assert visitor.page.locator("html").get_attribute("lang") == language
            problems += too_wide(visitor.page)
    assert problems == []


SCREENS = (
    1024,
    1100,
    1271,
    1280,
    1366,
    1440,
    1601,
    1920,
)  # under 1272 px, the panel is behind a button
# Texts on more than three lines, in a column that is too narrow for their words.
CUT = """() => [...document.querySelectorAll('td .badge, td.date')].filter(e => {
  const range = document.createRange();
  range.selectNodeContents(e.lastChild || e);
  return new Set([...range.getClientRects()].map(r => Math.round(r.top))).size > 3;
}).map(e => e.innerText)"""


@pytest.fixture
def laptop(imported, clock):  # noqa: F811
    """The longest names that the packages of a distribution can have."""
    now = clock.now
    server = Server.objects.create(name="web-front-01", address="192.0.2.1", release="ubuntu:24.04")
    seen = {"first_seen": now, "last_seen": now}
    rows = [
        ("openssh_server", "openssh-server", "9.6", "1:9.6p1-3ubuntu13.20", "package"),
        ("dotnet", "dotnet-runtime-8.0", "8.0.34", "8.0.34-0ubuntu1~24.04.1", "package"),
        ("linux_kernel", "uname -v; uname -r", "6.17.0-41", "6.17.0-41-generic", "command"),
        ("example_server", "registry.example.com/team/example-server", "1.2.0", "1.2.0", "docker"),
    ]
    for component, name, version, full, origin in rows:
        found = {"name": name, "version": version, "full_version": full, "origin": origin}
        found |= {"repository": "Example Enterprise Software Foundation"}
        row = Component.objects.create(name=component)
        Installation.objects.create(server=server, component=row, **found, **seen)
        decision = Decision.objects.create(component=row, decided_at=now, detectors="x")
        Choice.objects.create(decision=decision, vendor="linux", product=component)
        checked = CheckedVersion.objects.create(
            component=row,
            version=version,
            is_partial=False,
            serial=0,
            rules=0,
            decided_at=now,
            compared_at=now,
        )
        for number, kind in enumerate(("affected", "author", "review")):
            values = {"cve": f"CVE-2026-1001{number}", "kind": kind, "reason": TEXT[:200]}
            Result.objects.create(checked=checked, opened_at=now, **values)
        for pin in ("release o=UbuntuESMApps", "release o=UbuntuESM"):
            Pin.objects.create(server=server, package=name, pin=pin, file="/etc/apt/preferences")
    versions = [
        {"version": f"{'0123456789abcdef' * 2}01234567", "status": "affected"},
        {"version": "5.4.73", "lessThan": "5.5", "status": "affected"},
    ]
    scores = [
        {
            "source": "416baaa9-dc9f-4396-8d5f-8c081fb06d67",
            "type": "Secondary",
            "version": "3.1",
            "score": 9.8,
            "vector": "x",
        }
    ]
    content = {
        "configurations": [],
        "affected": [{"vendor": "linux", "product": "linux_kernel", "versions": versions}],
        "scores": scores,
        "exploited": "2026-12-01",
    }
    dates = {"modified_at": now, "published_at": now}
    for number in range(3):
        Vulnerability.objects.create(cve=f"CVE-2026-1001{number}", content=content, **dates)
    server.tags.add(Tag.objects.create(name="production"))
    PinReading.objects.create(server=server, state="read", checked_at=now, read_at=now)
    Job.objects.create(
        type="collect", status="done", server=server, started_at=now, finished_at=now
    )
    kernel = server.installations.get(component__name="linux_kernel")
    return [
        reverse("server_detail", args=[server.pk]),
        reverse("dashboard_server") + f"?server={server.pk}",
        reverse("installation_cves", args=[kernel.pk]),
        reverse("dashboard_places"),
        reverse("cve_list"),
        reverse("software_list"),
        reverse("audit_list"),
    ]


@pytest.mark.parametrize("language", ["en", "fr", "es"])
def test_no_table_scrolls_sideways_on_a_laptop(person, laptop, language):
    """What is out of sight on the right, such as the CVEs, is not seen."""
    visitor, problems = person(Role.ADMIN), []
    User.objects.update(language=language)
    page = visitor.page
    for url in laptop:
        assert page.goto(url).status == 200, url
        page.evaluate("() => document.querySelectorAll('details').forEach(e => e.open = true)")
        for width in SCREENS:
            page.set_viewport_size({"width": width, "height": 800})
            extra, tables = page.evaluate(SIZES)
            cut = page.evaluate(CUT)  # a column so narrow that its words are cut
            if extra > 0 or tables or cut:
                problems.append((url, width, extra, tables, cut))
    assert problems == []


def test_the_language_changes_in_one_click(person):
    """The same page comes back, with the keyboard too, and before the login."""
    visitor = person(Role.VIEWER)
    visitor.page.goto("/cves/?q=CVE-2026")
    visitor.page.get_by_role("button", name="Français").click()
    assert visitor.page.url.endswith("/cves/?q=CVE-2026")
    assert "CVE ouvertes" in visitor.text()
    button = visitor.page.get_by_role("button", name="English")
    button.focus()
    visitor.page.keyboard.press("Enter")
    visitor.page.get_by_role("heading", name="CVEs", exact=True).wait_for()
    unknown = person()
    unknown.open("login")
    unknown.page.get_by_role("button", name="Español").click()
    assert "Iniciar sesión" in unknown.text()


def test_pages_without_access_do_not_scroll(person, clock):
    visitor, viewer = person(), person(Role.VIEWER, name="al")
    visitor.open("login")
    viewer.open("user_list")
    problems = too_wide(visitor.page) + too_wide(viewer.page)
    viewer.page.goto(f"/{LONG}/")
    assert "Page not found" in viewer.text()
    assert problems + too_wide(viewer.page) == []


@pytest.mark.tag_rights
def test_an_admin_gives_the_tags_of_a_viewer(person, transactional_db):
    tag = Tag.objects.create(name=LONG)
    seen, hidden = (
        Server.objects.create(name=name, address="192.0.2.1") for name in ("web-1", "web-2")
    )
    seen.tags.add(tag)
    admin, viewer = person(Role.ADMIN), person(Role.VIEWER, name="bob")
    viewer.open("home")
    assert "No server is assigned to you." in viewer.text() and "0" not in viewer.text()
    problems = too_wide(viewer.page)
    admin.open("home")
    admin.press("Users who see no server: give them tags: 1", role="link")
    problems += too_wide(admin.page)
    admin.press("bob", role="link")
    admin.page.get_by_role("checkbox", name=LONG).check()
    admin.press("Save")
    assert LONG in admin.row("bob").inner_text()
    viewer.open("server_list")
    assert "web-1" in viewer.text() and "web-2" not in viewer.text()
    assert viewer.open("server_detail", hidden.pk).status == 404
    assert problems + too_wide(admin.page) == []


def test_a_page_that_scrolls_is_found(person):
    """The check itself: it must fail on a wide table."""
    visitor = person(Role.VIEWER)
    visitor.open("home")
    page = visitor.page
    page.set_viewport_size({"width": PHONE, "height": 800})
    page.evaluate("""() => {
      const box = document.createElement('div');
      box.className = 'table';
      box.append(document.createElement('pre'));
      box.firstChild.append('x'.repeat(500));
      box.firstChild.style.whiteSpace = 'pre';
      document.querySelector('main').append(box);
    }""")
    assert len(too_wide(page)) == 2  # on a phone, in both themes


@requires(Role.VIEWER)
def away(request):
    return redirect("http://192.0.2.1/x")


urlpatterns = [path("away/", away), path("", include("config.urls"))]


@pytest.mark.parametrize("url", ["/away/", "http://192.0.2.1/x"])
def test_another_machine_is_never_reached(person, settings, url):
    settings.ROOT_URLCONF = __name__
    visitor = person(Role.VIEWER)
    with pytest.raises(Error):
        visitor.page.goto(url)
    assert visitor.problems[0] == "request to another machine: http://192.0.2.1/x"
    visitor.problems.clear()


def test_a_refused_style_is_reported(person):
    visitor = person(Role.VIEWER)
    visitor.open("home")
    visitor.page.evaluate("document.body.innerHTML += '<p style=\"color: red\">text</p>'")
    visitor.page.wait_for_timeout(200)
    assert "Content Security Policy" in visitor.problems[0]
    visitor.problems.clear()
