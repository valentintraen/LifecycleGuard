"""What each role does, from click to click."""

# Fixtures imported from the other tests:
# ruff: noqa: F401, F811

from datetime import timedelta
from pathlib import Path

import pytest
from django.urls import reverse

from accounts.roles import Role
from audit.models import AuditEntry
from catalog.commands import limited
from config.navigation import MAIN
from inventory.models import Server, SSHProfile
from jobs.services import OFTEN, call_all, run_next
from lifecycle import automatic as eol
from lifecycle.models import Product
from matching import compare
from matching.models import Decision

from ..conftest import HOST_KEY, PASSWORD
from ..nvd_files import cve
from ..ssh_server import SSHServer
from ..test_collect import component, dpkg
from ..test_matching import author, cpe, nvd, publish
from ..test_nvd_import import imported, site, work
from .conftest import later

VERSION = limited("tool --version")
REPLIES = dpkg(nginx="1.22.1-9") | {VERSION: (0, b"tool 1.2.0\n")}
OLDER = {"modified": "2026-12-27T10:00:00.000"}


@pytest.fixture
def remote():
    server = SSHServer(HOST_KEY, replies=dict(REPLIES))
    yield server
    server.close()


@pytest.fixture
def profile(transactional_db):
    from config.crypto import encrypt

    secret = encrypt("fictional-password")
    values = {"username": "guard", "auth_type": "password", "encrypted_secret": secret}
    return SSHProfile.objects.create(name="Main", **values)


@pytest.fixture
def catalog(transactional_db):
    component("nginx", "nginx")
    pattern = {"type": "command", "target": "tool --version", "pattern": "tool (.+)"}
    return component("tool", pattern)


@pytest.fixture
def known(remote, profile):
    """A server whose host key is already approved."""
    key = f"{HOST_KEY.get_name()} {HOST_KEY.get_base64()}"
    values = {"address": "127.0.0.1", "port": remote.port, "profile": profile, "host_key": key}
    return Server.objects.create(name="web-1", **values)


@pytest.fixture
def cves(imported, publish):
    """The NVD and an author describe the product `example / tool`."""
    publish(
        cve("CVE-2026-0010", **nvd(cpe(versionEndExcluding="1.4"))),
        cve("CVE-2026-0011", **nvd(cpe(versionEndExcluding="1.3"))),
        cve("CVE-2026-0012", **author("< 1.4", "Tool", "Example")),
    )


def tick(clock):
    """The worker: its jobs, then its work of every 15 seconds, and the jobs that it asks for."""
    later(clock, minutes=1)
    work()
    call_all([eol.update, compare.request])
    work()
    later(clock, minutes=1)


def collect(person, server, clock):
    person.open("server_detail", server.pk)
    person.press("Collect now")
    tick(clock)
    person.page.reload()


def test_log_in_and_out(person, make_user):
    make_user("alice", Role.VIEWER)
    visitor = person()
    visitor.open("server_list")
    page = visitor.page
    assert "/login/" in page.url
    page.get_by_label("Username").fill("alice")
    page.get_by_label("Password").fill(PASSWORD)
    page.keyboard.press("Enter")
    page.get_by_role("heading", name="Servers", exact=True).wait_for()
    page.get_by_text("alice (Viewer)").click()
    visitor.press("Log out")
    visitor.open("server_list")
    assert "/login/" in page.url


def test_admin_adds_a_server(admin_page, remote, profile, catalog, clock):
    admin, page = admin_page, admin_page.page
    admin.open("server_create")
    page.get_by_label("Name").fill("web-1")
    page.get_by_label("Address").fill("127.0.0.1")
    page.get_by_label("Port").fill(str(remote.port))
    page.get_by_label("Profile").select_option("Main")
    admin.press("Save and collect")
    page.get_by_role("heading", name="web-1").wait_for()
    tick(clock)
    page.reload()
    # The password waits for the approval, and nothing is known meanwhile.
    assert [kind for kind, _ in remote.attempts if kind == "password"] == []
    text = admin.text()
    assert "Unknown: no collection has succeeded yet" in text and "Host key to approve" in text
    assert "None found" not in text and "0 CVE" not in text

    admin.press("The fingerprints match: approve")
    assert "Host key approved" in admin.text()
    collect(admin, Server.objects.get(), clock)
    assert ("password", "guard") in remote.attempts
    assert "1.22.1" in admin.row("nginx").inner_text()
    assert "1.2.0" in admin.row("tool --version").inner_text()


def test_products_are_chosen_and_one_is_left_out(admin_page, known, catalog, cves, clock):
    Product.objects.create(name="tool", label="Tool", confirmed_at=clock.now)
    manager, page = admin_page, admin_page.page
    collect(manager, known, clock)
    text = manager.row("tool --version").inner_text()
    assert "2 affect this version" in text and "1 according to its author" in text
    manager.open("eol_list")
    assert "Automatic: same name" in manager.row("tool").last.inner_text()

    manager.open("nvdproduct_match", catalog.pk)
    boxes = page.get_by_role("checkbox")
    assert page.get_by_role("checkbox", name="example / tool", exact=True).is_checked()
    chosen = [box for box in boxes.all() if box.is_checked()]
    assert chosen
    page.get_by_label("No product applies").check()
    for box in chosen:
        box.uncheck()
    manager.press("Save")
    assert "Choice saved for tool" in manager.text()
    catalog.detectors.create(type="command", target="tool-ng --version", pattern="(.+)")
    tick(clock)
    manager.open("nvdproduct_match", catalog.pk)
    assert not any(box.is_checked() for box in page.get_by_role("checkbox").all())


def test_product_left_out_does_not_come_back(admin_page, known, catalog, cves, publish, clock):
    both = nvd(cpe(versionEndExcluding="1.1")) | author(
        "< 1.4", "Example Tool", "Example Foundation"
    )
    publish(cve("CVE-2026-0020", modified="2026-12-27T11:30:00.000", **both))
    manager, page = admin_page, admin_page.page
    collect(manager, known, clock)
    manager.open("nvdproduct_match", catalog.pk)
    other = page.get_by_role("checkbox", name="example foundation / example tool", exact=True)
    assert other.is_checked()
    other.uncheck()
    manager.press("Save")
    Decision.objects.update(evaluated="again")
    tick(clock)
    manager.open("nvdproduct_match", catalog.pk)
    assert not other.is_checked()
    assert page.get_by_role("checkbox", name="example / tool", exact=True).is_checked()
    assert "left out by a person" in manager.row("example foundation / example tool").inner_text()


def test_manager_selects_everything_twice(manager_page, transactional_db):
    for number in range(3):
        Server.objects.create(name=f"web-{number}", address="192.0.2.1")
    manager, page = manager_page, manager_page.page
    manager.open("server_list")
    for _ in range(2):
        manager.press("Select all", role="link")
        boxes = page.get_by_role("checkbox", name="Select web-")
        page.wait_for_load_state()
        assert [box.is_checked() for box in boxes.all()] == [True] * 3
        boxes.nth(1).uncheck()
    assert [box.is_checked() for box in boxes.all()] == [True, False, True]
    manager.press("Collect the selected servers")
    assert "2" in page.get_by_role("status").inner_text()


def test_admin_selects_every_product_twice(admin_page, known, catalog, cves, publish, clock):
    publish(cve("CVE-2026-0021", **OLDER, **nvd(cpe("tool", "other", versionEndExcluding="9"))))
    manager, page = admin_page, admin_page.page
    collect(manager, known, clock)
    manager.open("nvdproduct_match", catalog.pk)
    assert "To decide" in manager.text()
    for _ in range(2):
        manager.press("Select all")
        first = page.get_by_role("checkbox", name="other / tool", exact=True)
        assert first.is_checked()
        first.uncheck()
    manager.press("Save")
    assert "To decide" not in manager.row("example / tool").inner_text()


def test_manager_marks_a_cve_then_undoes_it(manager_page, known, catalog, cves, clock):
    manager, page = manager_page, manager_page.page
    collect(manager, known, clock)
    manager.press("List the CVEs of tool", role="link")
    page.get_by_role("checkbox", name="CVE-2026-0010").check()
    page.get_by_role("button", name="Mark the selected CVEs as not concerned").first.click()
    page.get_by_label("Reason").fill("The module is disabled.")
    manager.press("Mark as not concerned")
    page.get_by_role("heading", name="Not concerned: 1").wait_for()
    assert "The module is disabled." in manager.text()
    assert "None found" not in manager.text()
    manager.press("Undo the mark of CVE-2026-0010", role="link")
    manager.press("Undo")
    page.get_by_role("checkbox", name="CVE-2026-0010").wait_for()
    assert "Former decisions: 1" in manager.text()


def test_viewer_only_reads(person, known, catalog, cves, clock):
    collect(person(Role.MANAGER), known, clock)
    viewer = person(Role.VIEWER)
    viewer.open("server_detail", known.pk)
    main = viewer.page.get_by_role("main")
    assert "affect this version" in viewer.text() and "1.22.1" in viewer.text()
    assert main.get_by_role("button").count() == 0
    assert main.get_by_role("link", name="Edit").count() == 0
    viewer.press("List the CVEs of tool", role="link")
    assert "CVE-2026-0010" in viewer.text()
    assert main.get_by_role("button").count() == main.get_by_role("checkbox").count() == 0
    for name, *args in (["server_edit", known.pk], ["job_list"], ["user_list"]):
        assert viewer.open(name, *args).status == 403
        assert "Access denied" in viewer.text()
        assert viewer.page.get_by_role("link", name="Administration").count() == 0


def test_failures_are_never_an_absence(manager_page, known, remote, catalog, cves, clock):
    manager = manager_page
    port = known.port
    Server.objects.update(port=1)  # nothing answers there
    collect(manager, known, clock)
    text = manager.text()
    assert "Failed" in text and "Unknown: no collection has succeeded yet" in text
    assert "0 CVE" not in text and "None found" not in text and "No component" not in text

    Server.objects.update(port=port)
    collect(manager, known, clock)
    assert "affect this version" in manager.text()
    Server.objects.update(port=1)
    collect(manager, known, clock)
    text = manager.text()
    assert "Failed" in text and "may have changed since" in text
    assert "1.2.0" in manager.row("tool --version").inner_text()
    assert "affect this version" in text


def test_keyboard_only(admin_page, remote, profile, catalog):
    """Nothing is clicked: Tab, Space, Enter and the letters."""
    manager, page = admin_page, admin_page.page

    def focused():
        script = "e => [e.innerText || '', e.getAttribute('aria-label') || '', e.name || '']"
        return page.locator(":focus").evaluate(script)

    def reach(text):
        for _ in range(80):
            page.keyboard.press("Tab")
            if page.locator(":focus").count() and text in focused():
                return
        raise AssertionError(f"not reached with the keyboard: {text}")

    manager.open("server_admin")
    page.keyboard.press("Tab")
    assert focused()[0] == "Skip to content"
    page.keyboard.press("Enter")  # the menu is skipped
    reach("Add a server")
    page.keyboard.press("Enter")
    page.get_by_role("heading", name="Add a server").wait_for()
    for name, value in (("name", "web-1"), ("address", "127.0.0.1")):
        reach(name)
        page.keyboard.type(value)
    reach("Save and collect")
    page.keyboard.press("Enter")
    page.get_by_role("heading", name="web-1").wait_for()

    Server.objects.create(name="web-2", address="192.0.2.1")
    manager.open("server_list")
    reach("Select web-2")
    page.keyboard.press("Space")
    assert page.get_by_role("checkbox", name="Select web-2").is_checked()
    page.keyboard.press("Shift+Tab")
    assert page.get_by_role("checkbox", name="Select web-1").is_checked() is False


@pytest.mark.parametrize("width", [360, 1280])
def test_the_menus_open_the_pages(admin_page, width):
    """The only test that uses the menus. The keyboard opens the one of the account."""
    page = admin_page.page
    page.set_viewport_size({"width": width, "height": 800})
    menu = page.get_by_role("navigation", name="Main")
    admin_page.open("home")
    opens = page.get_by_role("checkbox", name="Show the menu")
    if width == 360:
        assert not menu.is_visible()
        opens.press("Space")  # from the keyboard
    assert menu.get_by_role("link").all_inner_texts() == [label for label, _, _ in MAIN]
    menu.get_by_role("link", name="All servers").click()
    page.get_by_role("heading", name="Servers", exact=True).wait_for()

    administration = page.get_by_role("link", name="Administration")
    assert not administration.is_visible()
    page.locator("summary").first.focus()
    page.keyboard.press("Enter")
    administration.wait_for()
    page.keyboard.press("Tab")
    page.keyboard.press("Enter")
    page.get_by_role("heading", name="Servers", exact=True).wait_for()
    categories = page.get_by_role("navigation", name="Administration")
    if width == 360:
        opens.press("Space")
    names = categories.get_by_role("link").all_inner_texts()
    assert names.pop(0) == "Back to the dashboards" and len(names) == 20
    assert not menu.is_visible()
    for name in names:
        if width == 360 and not opens.is_checked():
            opens.press("Space")
        categories.get_by_role("link", name=name, exact=True).click()
        page.get_by_role("heading", level=1, name=name, exact=True).wait_for()
        current = page.locator("[aria-current=page]", has_text=name)
        current.wait_for(state="attached")  # on a phone, the panel of a new page is closed
    if width == 360:
        opens.press("Space")
    categories.get_by_role("link", name="Back to the dashboards").click()
    page.wait_for_url(admin_page.address + reverse("home"))
    assert menu.is_visible() is (width == 1280)
    assert not categories.is_visible()


def test_the_open_menu_hides_nothing_on_a_phone(person):
    """It stays open when the focus leaves it."""
    page = person(Role.ADMIN, name="al").page
    page.set_viewport_size({"width": 360, "height": 800})
    page.goto(reverse("server_list"))
    page.locator("summary").first.focus()
    page.keyboard.press("Enter")
    below = page.locator("header").bounding_box()
    menu = page.locator(".account > div").bounding_box()
    assert menu["y"] + menu["height"] <= below["y"] + below["height"]


def test_another_machine_is_refused(person):
    """The protection of these tests."""
    visitor = person(Role.VIEWER)
    with pytest.raises(Exception, match="ERR_FAILED"):
        visitor.page.goto("http://192.0.2.1/")
    assert visitor.problems.pop().startswith("request to another machine")


def test_audit_log_in_a_file_then_shorter(person, clock):
    AuditEntry.objects.create(action="Tag created", object_type="tag", object_name="Old one")
    AuditEntry.objects.update(created_at=clock.now - timedelta(days=200))
    admin = person(Role.ADMIN)
    admin.open("audit_list")
    admin.press("Download", role="link")
    first = f"{clock.now - timedelta(days=300):%Y-%m-%d}"
    admin.page.get_by_label("First day (UTC)").fill(first)
    with admin.page.expect_download() as found:
        admin.press("Download")
    assert found.value.suggested_filename == f"audit-log_{first}_{clock.now:%Y-%m-%d}.csv"
    assert "Old one" in Path(found.value.path()).read_text()
    admin.open("audit_retention")
    admin.page.get_by_label("Days").fill("90")
    admin.press("Save")
    assert "1 entry before" in admin.text()
    admin.press("Save and delete")
    assert "90 days." in admin.text() and "Old one" in admin.text()
    call_all(OFTEN)
    admin.open("audit_list")
    assert "Old one" not in admin.text()
    assert "old entries of the audit log deleted" in admin.text()


@pytest.mark.parametrize("width", [360, 1280])
def test_a_filtered_list_in_a_file(person, known, catalog, clock, width):
    collect(person(Role.MANAGER), known, clock)
    viewer = person(Role.VIEWER)
    viewer.page.set_viewport_size({"width": width, "height": 800})
    viewer.page.goto(reverse("software_list") + "?q=tool")
    for name in ("Excel", "CSV"):
        with viewer.page.expect_download() as found:
            viewer.press(name)
        assert found.value.suggested_filename.startswith("software_")
    content = Path(found.value.path()).read_text()
    assert "Chosen filter" in content and "1.2.0" in content and "nginx" not in content


def test_a_deleted_account_becomes_anonymous(person, make_user):
    make_user("bob", Role.VIEWER)
    admin = person(Role.ADMIN)
    admin.open("user_list")
    admin.press("bob", role="link")
    with admin.page.expect_download() as found:
        admin.press("Export the data of this account")
    assert '"username": "bob"' in Path(found.value.path()).read_text()
    admin.press("Delete this user", role="link")
    admin.press("Delete user")
    admin.press("Names of the deleted accounts", role="link")
    admin.press("Make bob anonymous")
    assert "2 entries" in admin.text()
    admin.press("Make anonymous")
    assert "The account is now anonymous: Deleted account no." in admin.text()
    admin.open("audit_list")
    assert "Deleted account no." in admin.text() and "bob" not in admin.text()
