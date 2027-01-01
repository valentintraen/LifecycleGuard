import pytest
from django.db import connection

from accounts.roles import Role
from audit.models import AuditEntry
from config.crypto import decrypt
from inventory.models import Server, SSHProfile, Tag
from inventory.rules import parse_server_lines

# Not a real key: only its first line is checked.
KEY = "-----{0} OPENSSH PRIVATE KEY-----\nfictional-key-content\n-----{1} OPENSSH PRIVATE KEY-----"
KEY = KEY.format("BEGIN", "END")
OTHER_KEY = KEY.replace("fictional", "replaced")
PASSPHRASE = " fictional passphrase "
SSH_PASSWORD = "fictional-ssh-password"


@pytest.fixture
def own_client(client, make_user):
    client.force_login(make_user("mia", Role.ADMIN))
    return client


@pytest.fixture
def web():
    return Tag.objects.create(name="Web")


def server_data(**changes):
    return {"name": "web-1", "address": "192.0.2.1", "port": "22", "notes": "", **changes}


def profile_data(**changes):
    return {"name": "Main", "username": "guard", "auth_type": "key", **changes}


def last_entry():
    entry = AuditEntry.objects.first()
    return entry.action, entry.object_name, entry.details


def names(response):
    return [server.name for server in response.context["page"]]


# Servers


def test_server_life(own_client, web):
    data = server_data(tags=[web.pk])
    assert own_client.post("/servers/new/", data)["Location"] == "/servers/manage/"
    server = Server.objects.get()
    assert last_entry() == (
        "server created",
        "web-1",
        {"name": "web-1", "address": "192.0.2.1", "port": 22, "tags": "Web"},
    )

    own_client.post(f"/servers/{server.pk}/edit/", server_data(port="2222", is_suspended="on"))
    changes = {"port": [22, 2222], "tags": ["Web", ""], "suspended": [False, True]}
    assert last_entry() == ("server updated", "web-1", changes)

    count = AuditEntry.objects.count()
    own_client.post(f"/servers/{server.pk}/edit/", server_data(port="2222", is_suspended="on"))
    assert AuditEntry.objects.count() == count

    own_client.post(f"/servers/{server.pk}/delete/")
    assert not Server.objects.exists()
    assert last_entry()[:2] == ("server deleted", "web-1")


@pytest.mark.parametrize(
    "changes",
    [{"name": "WEB-0"}, {"address": "192.0.2.300"}, {"port": "0"}, {"port": "65536"}, {"name": ""}],
)
def test_invalid_server_is_refused(own_client, changes):
    Server.objects.create(name="web-0", address="192.0.2.9")
    assert own_client.post("/servers/new/", server_data(**changes)).status_code == 200
    assert Server.objects.count() == 1


def test_search_and_filters(own_client, web):
    for i, suspended in enumerate([False, True, False]):
        Server.objects.create(name=f"web-{i}", address=f"192.0.2.{i}", is_suspended=suspended)
    db = Server.objects.create(name="db", address="db.example.com")
    Server.objects.get(name="web-0").tags.add(web)
    db.tags.add(web)

    def search(query):
        return names(own_client.get(f"/servers/?{query}"))

    assert search("") == ["db", "web-0", "web-1", "web-2"]
    assert search("q=WEB") == ["web-0", "web-1", "web-2"]
    assert search("q=example.com") == ["db"]
    assert search("q=web&status=suspended") == ["web-1"]
    assert search(f"q=web&tag={web.pk}&status=active") == ["web-0"]
    assert b"Select a valid choice" in own_client.get("/servers/?tag=999").content


def test_filters_are_kept_from_page_to_page(own_client):
    Server.objects.bulk_create(Server(name=f"web-{i:02}", address="192.0.2.1") for i in range(51))
    content = own_client.get("/servers/?q=web").content.decode()
    assert 'href="?q=web&amp;page=2"' in content
    assert names(own_client.get("/servers/?q=web&page=2")) == ["web-50"]


def test_server_list_does_not_query_per_server(own_client, web, django_assert_max_num_queries):
    for i in range(20):
        Server.objects.create(name=f"web-{i}", address="192.0.2.1").tags.add(web)
    with django_assert_max_num_queries(12):
        own_client.get("/servers/")


def test_notes_are_escaped(own_client):
    server = Server.objects.create(name="web-1", address="192.0.2.1", notes="<script>x</script>")
    assert b"<script>" not in own_client.get(f"/servers/{server.pk}/").content


def test_viewer_sees_no_edit_link(client, make_user, web):
    server = Server.objects.create(name="web-1", address="192.0.2.1")
    client.force_login(make_user("vic"))
    for url in ["/servers/", f"/servers/{server.pk}/", "/tags/"]:
        content = client.get(url).content.decode()
        assert not [link for link in ("/new/", "/edit/", "/delete/", "/bulk/") if link in content]


# Bulk add


def test_bulk_add(own_client, web):
    profile = SSHProfile.objects.create(name="Main", username="guard")
    text = "web-1, 192.0.2.1\nweb-2, 192.0.2.2, 2222"
    data = {"servers": text, "profile": profile.pk, "tags": [web.pk]}
    assert own_client.post("/servers/bulk/", data).status_code == 302
    rows = Server.objects.values_list("name", "address", "port", "profile", "tags")
    assert list(rows) == [
        ("web-1", "192.0.2.1", 22, profile.pk, web.pk),
        ("web-2", "192.0.2.2", 2222, profile.pk, web.pk),
    ]
    assert AuditEntry.objects.filter(action="server created").count() == 2


@pytest.mark.parametrize("bad", ["web-3, 192.0.2.300", "OLD, 192.0.2.3", "web-1, 192.0.2.3"])
def test_bulk_add_with_one_invalid_line_saves_nothing(own_client, bad):
    Server.objects.create(name="old", address="192.0.2.9")
    text = f"web-1, 192.0.2.1\nweb-2, 192.0.2.2\n{bad}"
    response = own_client.post("/servers/bulk/", {"servers": text})
    assert b"Line 3: " in response.content
    assert b"web-2, 192.0.2.2" in response.content  # the list can be corrected
    assert Server.objects.count() == 1
    assert not AuditEntry.objects.filter(action="server created").exists()


@pytest.mark.django_db(transaction=True)
def test_name_taken_during_a_bulk_add_saves_nothing(own_client, monkeypatch):
    Server.objects.create(name="web-2", address="192.0.2.9")
    monkeypatch.setattr(
        "inventory.forms.BulkForm.clean_servers",
        lambda form: parse_server_lines(form.cleaned_data["servers"])[0],
    )
    data = {"servers": "web-1, 192.0.2.1\nweb-2, 192.0.2.2"}
    assert b"Nothing was saved" in own_client.post("/servers/bulk/", data).content
    assert Server.objects.count() == 1


# Tags


def test_deleting_a_tag_keeps_its_servers(own_client, web):
    server = Server.objects.create(name="web-1", address="192.0.2.1")
    server.tags.add(web)
    own_client.post(f"/tags/{web.pk}/delete/")
    assert not Tag.objects.exists()
    assert Server.objects.count() == 1


# SSH profiles


def stored(profile):
    profile.refresh_from_db()
    passphrase = profile.encrypted_passphrase
    return decrypt(profile.encrypted_secret), passphrase and decrypt(passphrase)


def test_secrets_are_kept_or_replaced(admin_client):
    data = profile_data(private_key=KEY.replace("\n", "\r\n"), passphrase=PASSPHRASE)
    assert admin_client.post("/ssh-profiles/new/", data).status_code == 302
    profile = SSHProfile.objects.get()
    url = f"/ssh-profiles/{profile.pk}/"
    assert stored(profile) == (KEY + "\n", PASSPHRASE)

    admin_client.post(url, profile_data(username="other"))
    assert stored(profile) == (KEY + "\n", PASSPHRASE)
    assert last_entry() == ("SSH profile updated", "Main", {"username": ["guard", "other"]})

    admin_client.post(url, profile_data(username="other", private_key=OTHER_KEY))
    assert stored(profile) == (OTHER_KEY + "\n", "")
    assert last_entry() == ("SSH profile updated", "Main", {"private_key": "set"})

    without = admin_client.post(url, profile_data(auth_type="password"))
    assert b"This field is required" in without.content
    assert stored(profile) == (OTHER_KEY + "\n", "")

    admin_client.post(url, profile_data(auth_type="password", password=SSH_PASSWORD))
    assert stored(profile) == (SSH_PASSWORD, "")


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"private_key": "ssh-ed25519 AAAA public"},
        {"private_key": KEY, "password": SSH_PASSWORD},
        {"auth_type": "password"},
        {"auth_type": "password", "password": SSH_PASSWORD, "private_key": KEY},
    ],
)
def test_invalid_profile_is_refused(admin_client, changes):
    response = admin_client.post("/ssh-profiles/new/", profile_data(**changes))
    assert response.status_code == 200
    assert not SSHProfile.objects.exists()


def test_secrets_never_leave_the_application(admin_client, caplog):
    secrets = ["fictional-key-content", PASSPHRASE.strip(), SSH_PASSWORD]
    caplog.set_level("INFO")
    admin_client.post("/ssh-profiles/new/", profile_data(private_key=KEY, passphrase=PASSPHRASE))
    data = profile_data(name="Second", auth_type="password", password=SSH_PASSWORD)
    admin_client.post("/ssh-profiles/new/", data)
    assert SSHProfile.objects.count() == 2

    # An error displays the form again: the submitted secrets must not come back with it.
    everything = profile_data(private_key=KEY, passphrase=PASSPHRASE, password=SSH_PASSWORD)
    seen = [admin_client.post("/ssh-profiles/new/", everything).content.decode()]
    urls = ["/ssh-profiles/", "/audit/", "/servers/new/"]
    urls += [f"/ssh-profiles/{profile.pk}/" for profile in SSHProfile.objects.all()]
    seen += [admin_client.get(url).content.decode() for url in urls]
    with connection.cursor() as cursor:
        for table in ("inventory_sshprofile", "audit_auditentry"):
            cursor.execute(f"SELECT * FROM {table}")
            seen.append(str(cursor.fetchall()))
    seen.append(caplog.text)
    assert not [secret for secret in secrets for text in seen if secret in text]
    tokens = SSHProfile.objects.values_list("encrypted_secret", flat=True)
    assert not [token for token in tokens for text in seen[:-3] if token in text]


def test_profile_in_use_cannot_be_deleted(admin_client):
    profile = SSHProfile.objects.create(name="Main", username="guard")
    server = Server.objects.create(name="web-1", address="192.0.2.1", profile=profile)
    url = f"/ssh-profiles/{profile.pk}/delete/"
    assert b"used by at least one server" in admin_client.post(url).content
    assert SSHProfile.objects.exists()
    assert not AuditEntry.objects.filter(action="SSH profile deleted").exists()

    server.delete()
    assert admin_client.post(url).status_code == 302
    assert not SSHProfile.objects.exists()
