"""Tags of the servers: given by a person, or by the name of the server."""

import time

import pytest
from django.db import connection

from audit.models import AuditEntry
from inventory import services
from inventory.models import Server, ServerTag, SSHProfile, Tag
from notify.models import Contact

NEW = "/tags/new/"


@pytest.fixture
def servers(db):
    names = ["web-1", "Web-2", "db-1", "db-1-test"]
    return {name: Server.objects.create(name=name, address="192.0.2.1") for name in names}


def names(tag):
    return sorted(Server.objects.filter(tags=tag).values_list("name", flat=True))


def values(expression="", name="Web", **fields):
    return {"name": name, "color": "teal", "expression": expression} | fields


def save(client, expression, url=NEW, **fields):
    data = values(expression, checked=expression, **fields)
    assert client.post(url, data)["Location"] == "/tags/"
    return Tag.objects.get(name=data["name"])


def rename(client, server, name, **fields):
    data = {"name": name, "address": server.address, "port": 22, "action": "save"}
    assert client.post(f"/servers/{server.pk}/edit/", data | fields).status_code == 302


def test_the_servers_are_displayed_before_saving(admin_client, servers):
    response = admin_client.post(NEW, values("^web-"))
    assert response.status_code == 200 and not Tag.objects.exists()
    context = response.context
    assert (context["found"], context["gained"], context["lost"]) == (
        ["web-1", "Web-2"],
        ["web-1", "Web-2"],
        [],
    )
    # Another expression than the one that was displayed is displayed too.
    response = admin_client.post(NEW, values("^db-", checked="^web-"))
    assert response.context["found"] == ["db-1", "db-1-test"] and not Tag.objects.exists()
    tag = save(admin_client, "^web-")
    assert names(tag) == ["Web-2", "web-1"]
    entry = AuditEntry.objects.get(action="tag created")
    assert entry.details["given to"] == "web-1, Web-2"
    # Without an expression, there is nothing to display first.
    assert admin_client.post(NEW, values(name="Other")).status_code == 302


def test_the_tag_follows_the_names(admin_client, servers):
    tag = save(admin_client, "^web-")
    data = {"name": "web-3", "address": "192.0.2.3", "port": 22, "action": "save"}
    admin_client.post("/servers/new/", data)
    admin_client.post("/servers/bulk/", {"servers": "web-4, 192.0.2.4\nmail, 192.0.2.5"})
    assert names(tag) == ["Web-2", "web-1", "web-3", "web-4"]
    created = AuditEntry.objects.filter(action="server created")
    assert {
        entry.object_name: entry.details.get("tags given by the name") for entry in created
    } == {
        "web-3": "Web",
        "web-4": "Web",
        "mail": None,
    }
    rename(admin_client, servers["web-1"], "old-1")
    rename(admin_client, servers["db-1"], "web-5")
    assert names(tag) == ["Web-2", "web-3", "web-4", "web-5"]
    entry = AuditEntry.objects.filter(action="server updated").first()
    assert entry.details["tags given by the name"] == ["", "Web"]


def test_what_a_person_gave_is_never_removed(admin_client, servers):
    tag = Tag.objects.create(name="Web")
    services.give_tags(servers["db-1"], [tag])
    services.give_tags(servers["web-1"], [tag])
    url = f"/tags/{tag.pk}/"
    save(admin_client, "^web-", url)
    assert names(tag) == ["Web-2", "db-1", "web-1"]
    context = admin_client.post(url, values("^mail")).context
    assert (context["gained"], context["lost"]) == ([], ["Web-2"])
    save(admin_client, "^mail", url)
    assert names(tag) == ["db-1", "web-1"]
    assert AuditEntry.objects.first().details["taken from"] == "Web-2"
    save(admin_client, "", url)
    assert names(tag) == ["db-1", "web-1"]


def test_a_person_does_not_remove_what_the_name_gives(admin_client, servers):
    tag = save(admin_client, "^web-")
    server, url = servers["web-1"], f"/servers/{servers['web-1'].pk}/edit/"
    page = admin_client.get(url)
    assert "Given by the name: Web." in page.content.decode()
    assert page.context["form"].initial["tags"] == []
    rename(admin_client, server, "web-1", tags=[tag.pk])
    assert AuditEntry.objects.first().details == {"tags": ["", "Web"]}
    rename(admin_client, server, "web-1")
    assert names(tag) == ["Web-2", "web-1"]
    link = ServerTag.objects.get(server=server)
    assert (link.by_person, link.by_name) == (False, True)


def test_several_tags_and_their_colors(admin_client, servers):
    web, test = save(admin_client, "^web-"), save(admin_client, "-(test|1)$", name="Test")
    assert names(test) == ["db-1", "db-1-test", "web-1"]
    page = admin_client.get(f"/servers/{servers['web-1'].pk}/").content.decode()
    assert page.index(">Test</a>") < page.index(">Web</a>")
    assert f'<a class="tag teal" href="/servers/?tag={web.pk}">' in page
    assert services.next_color() == "blue"
    # As many colors as possible before one is used again
    for number in range(9):
        Tag.objects.create(name=f"t{number}", color=services.next_color())
    assert set(Tag.objects.values_list("color", flat=True)) == set(Tag.Color.values)


@pytest.mark.parametrize("expression", ["(", "[a", "a{5,2}", r"(a)\1", "x" * 101, "***"])
def test_wrong_expression(admin_client, servers, expression):
    response = admin_client.post(NEW, values(expression, checked=expression))
    assert response.status_code == 200 and response.context["form"].errors["expression"]
    assert not Tag.objects.exists()


@pytest.mark.parametrize(
    "expression",
    ["^(a+)+$", "(((((a{1,99}){1,99}){1,99}){1,99}){1,99})b", "((a|a)*)*b", "(.*)*(.*)*(.*)*x$"],
)
def test_no_expression_blocks_the_application(admin_client, expression):
    Server.objects.create(name="a" * 99 + "!", address="192.0.2.1")
    started = time.monotonic()
    admin_client.post(NEW, values(expression, checked=expression))
    assert time.monotonic() - started < 6
    with connection.cursor() as cursor:
        cursor.execute("SHOW statement_timeout")
        assert cursor.fetchone() != (services.EXPRESSION_TIME,)


def test_an_expression_that_fails_later_is_never_silent(admin_client, servers):
    """A server without its tag would be missing in a limited collection, and nobody would know."""
    tag = Tag.objects.create(name="Web", expression="(")
    ServerTag.objects.create(server=servers["web-1"], tag=tag, by_person=False, by_name=True)
    data = {"name": "web-3", "address": "192.0.2.3", "port": 22, "action": "save"}
    lines = {"servers": "web-4, 192.0.2.4"}
    edit = f"/servers/{servers['web-1'].pk}/edit/"
    for url, sent in (("/servers/new/", data), ("/servers/bulk/", lines), (edit, data)):
        page = admin_client.post(url, sent).content.decode()
        assert "the expression of these tags cannot be evaluated: Web." in page
    assert Server.objects.count() == 4 and names(tag) == ["web-1"]


def test_many_servers_at_once(admin_client):
    for number in range(10):
        Tag.objects.create(name=f"t{number}", expression=f"{number}$")
    text = "\n".join(f"web-{number}, 192.0.2.1" for number in range(100))
    started = time.monotonic()
    admin_client.post("/servers/bulk/", {"servers": text})
    assert time.monotonic() - started < 10
    assert ServerTag.objects.filter(by_name=True).count() == 100


def test_an_expression_is_never_a_command(admin_client, servers):
    text = "'; DROP TABLE inventory_server; --"
    save(admin_client, text)
    save(admin_client, "<b>x", name="<i>Tag")
    page = admin_client.get("/tags/").content.decode()
    assert "<b>x" not in page and "&lt;b&gt;x" in page and "<i>Tag" not in page
    assert Server.objects.count() == 4


def test_what_the_tag_limits_is_displayed(admin_client, servers):
    tag = Tag.objects.create(name="Web")
    webhook = Contact.objects.create(name="Chat").notifications.create(
        name="Chat", template="cve", is_limited=True
    )
    webhook.tags.add(tag)
    page = admin_client.post(f"/tags/{tag.pk}/", values("^web-")).content.decode()
    assert "This tag limits: Notification Chat" in page
    label = f'<a class="tag blue" href="/servers/?tag={tag.pk}">Web</a>'
    assert label in admin_client.get("/webhooks/").content.decode()


def test_the_list_is_in_order(admin_client):
    for name in ("web", "App", "db"):
        Tag.objects.create(name=name)
    tags = admin_client.get("/tags/").context["tags"]
    assert [tag.name for tag in tags] == ["App", "db", "web"]


def test_wrong_color(admin_client):
    response = admin_client.post(NEW, values(color='blue" onclick="x'))
    assert response.context["form"].errors["color"] and not Tag.objects.exists()


HOSTILE = '<button formaction="/x/">Save</button>'


def test_the_name_of_a_tag_is_never_html(admin_client, servers):
    """A manager chooses it. In the form of a server, a button would act as the admin who clicks."""
    tag = save(admin_client, "^web-", name=HOSTILE)
    server = servers["web-1"]
    urls = [
        "/tags/",
        f"/tags/{tag.pk}/",
        f"/tags/{tag.pk}/delete/",
        "/servers/",
        f"/servers/?tag={tag.pk}",
        "/servers/new/",
        "/servers/bulk/",
        f"/servers/{server.pk}/",
        f"/servers/{server.pk}/edit/",
        "/audit/",
    ]
    for url in urls:
        page = admin_client.get(url)
        assert page.status_code == 200, url
        assert "<button formaction" not in page.content.decode(), url
    page = admin_client.get(f"/servers/{server.pk}/edit/").content.decode()
    assert "Given by the name: &lt;button" in page and "<details open>" in page


def test_a_lost_tag_is_told(admin_client, servers):
    """The server leaves what the tag limits: without this message, nobody would know."""
    tag = save(admin_client, "^web-")
    webhook = Contact.objects.create(name="Chat").notifications.create(
        name="Chat", template="cve", is_limited=True
    )
    webhook.tags.add(tag)
    url = f"/servers/{servers['web-1'].pk}/edit/"
    data = {"name": "old-1", "address": "192.0.2.1", "port": 22, "action": "save"}
    page = admin_client.post(url, data, follow=True).content.decode()
    assert "old-1 lost these tags with its former name: Web." in page
    assert "These tags limit: Notification Chat." in page
    page = admin_client.post(url, data | {"name": "web-9"}, follow=True).content.decode()
    assert "web-9 got these tags from its name: Web." in page and "lost these" not in page
    # Still given by a person: it is not lost.
    services.give_tags(servers["web-1"], [tag])
    page = admin_client.post(url, data | {"tags": [tag.pk]}, follow=True).content.decode()
    assert "lost these" not in page


def test_the_default_button_gives_the_tags_too(admin_client, servers):
    tag = save(admin_client, "^web-")
    profile = SSHProfile.objects.create(name="Deploy", username="deploy")
    data = {"name": "web-7", "address": "192.0.2.7", "port": 22, "profile": profile.pk}
    data["action"] = "collect"
    admin_client.post("/servers/new/", data)
    assert "web-7" in names(tag)
    url = f"/servers/{servers['db-1'].pk}/edit/"
    admin_client.post(url, data | {"name": "web-8"})
    assert "web-8" in names(tag)


def test_given_by_a_person_then_by_the_name_too(admin_client, servers):
    tag = Tag.objects.create(name="Web")
    services.give_tags(servers["web-1"], [tag])
    save(admin_client, "^web-", f"/tags/{tag.pk}/")
    services.give_tags(servers["web-1"], [])
    link = ServerTag.objects.get(server=servers["web-1"], tag=tag)
    assert (link.by_person, link.by_name) == (False, True)


@pytest.mark.parametrize("change", ["tag", "server", "servers", "no tag", "no server"])
def test_every_change_takes_the_lock(admin_client, servers, change):
    tag = Tag.objects.create(name="Web")
    server = servers["web-1"]
    data = {"name": "web-3", "address": "192.0.2.3", "port": 22, "action": "save"}
    url, sent = {
        "tag": (NEW, values(name="Other")),
        "server": ("/servers/new/", data),
        "servers": ("/servers/bulk/", {"servers": "web-4, 192.0.2.4"}),
        "no tag": (f"/tags/{tag.pk}/delete/", {}),
        "no server": (f"/servers/{server.pk}/delete/", {}),
    }[change]
    assert admin_client.post(url, sent).status_code == 302
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = %s "
            "AND pid = pg_backend_pid()",
            [services._TAGS_LOCK],
        )
        assert cursor.fetchone() == (1,)


def test_an_expression_that_fails_after_the_preview(admin_client, servers, monkeypatch):
    def fail(**kwargs):
        raise services.WrongExpression

    monkeypatch.setattr(services, "follow_names", fail)
    page = admin_client.post(NEW, values("^web-", checked="^web-")).content.decode()
    assert "Nothing was saved: it takes too much time." in page and not Tag.objects.exists()
