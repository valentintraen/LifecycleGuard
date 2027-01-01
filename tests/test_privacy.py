"""Personal data (SEC-11): sessions, export of an account, names of the deleted accounts."""

import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Event
from time import sleep

import pytest
from django.apps import apps
from django.contrib.sessions.models import Session
from django.core import serializers
from django.db import connection, models, transaction
from django.test import Client
from django.utils import timezone, translation

from accounts import services as accounts
from accounts.models import User
from accounts.roles import Role
from api.models import Token
from audit.log import record
from audit.models import AuditEntry
from catalog.models import Component
from config.language import person, tr
from exemptions.models import Exemption
from inventory.models import Server, Tag
from jobs.models import Job
from jobs.services import OFTEN, call_all
from lifecycle.models import ManualDate
from privacy import services
from privacy.models import DeletedAccount

from .test_language import choose

pytestmark = pytest.mark.django_db
TEXT = (models.CharField, models.TextField, models.JSONField, models.ForeignKey)
NAME = "bob.example@example.com"


def leave_traces(user, number=1):
    """One item in each table that copies a name."""
    component = Component.objects.get_or_create(name="tool")[0]
    now = timezone.now()
    record(user, "Tag created", None, name=f"Tag {number}", kind="tag")
    Exemption.objects.create(
        component=component,
        source="nvd",
        origin="docker",
        version=f"{number}.0",
        cve="CVE-2026-0001",
        reason="Not used here.",
        state=[],
        author=user,
        author_name=user.username,
        created_at=now,
        closed_at=now,
        closing="undone",
        closing_reason=f"Undone by {user.username}.",
    )
    token = Token(
        name=f"Tool {number}", created_by=user.username, expires_on=now.date() + timedelta(days=9)
    )
    token.renew()
    token.save()
    ManualDate.objects.create(
        component=component, version=f"{number}", author=user.username, entered_at=now
    )
    server = Server.objects.create(name=f"web-{number}", address="192.0.2.1")
    Job.objects.create(type="collect", server=server, requested_by=user, status="done")


def delete_a_tag_of(user, admin, name="Old tag"):
    """Its entry in the audit log lists the accounts that it limited."""
    tag = Tag.objects.create(name=name)
    others = [User.objects.get_or_create(username=f"{word}{NAME}")[0] for word in ("a", "z")]
    for account in (user, *others):
        account.tags.add(tag)
    client = Client()
    client.force_login(admin)
    client.post(f"/tags/{tag.pk}/delete/", secure=True)
    assert f"User {NAME}, " in AuditEntry.objects.get(object_name=name).details["it limited"]


def everything():
    """The whole base, as text."""
    rows = [
        row
        for model in apps.get_models()
        if model is not Session
        for row in model._base_manager.all()
    ]
    return serializers.serialize("json", rows)


@pytest.fixture
def make(admin):
    def do(number=1):
        user = User(username=NAME, role=Role.MANAGER)
        accounts.create_user(admin, user, "fictional-password-1")
        leave_traces(user, number)
        return user

    return do


@pytest.fixture
def deleted(admin, make):
    user = make()
    delete_a_tag_of(user, admin)
    accounts.delete_user(admin, user.pk)


def copies():
    """The exact name, and not the ones that contain it."""
    return len(re.findall(rf"(?<![a-z]){re.escape(NAME)}", everything()))


def anonymize(client, name=NAME, seen=""):
    url = "/users/deleted/anonymize/"
    return client.post(url, {"name": name, "seen": seen}, follow=True).content.decode()


# Names of the deleted accounts


def test_the_name_is_nowhere_afterwards(deleted, admin_client):
    assert copies() == 8  # 3 entries and a list, a mark and its end, a token, a date
    page = admin_client.get("/users/deleted/").content.decode()
    assert NAME in page and services.deleted_names() == [(NAME, 8)]

    page = anonymize(admin_client)
    assert "replaced in 8 entries" in page and "has the same name today" not in page
    assert copies() == 8  # nothing before the confirmation

    page = anonymize(admin_client, seen="8")
    new = str(DeletedAccount.objects.get())
    assert re.fullmatch(r"Deleted account no\. \d+", new)
    assert new in page and "No name of a deleted account is left" in page
    assert copies() == 0
    assert set(Exemption.objects.values_list("author_name", "closing_reason")) == {
        (new, f"Undone by {new}.")
    }
    assert Token.objects.get().created_by == ManualDate.objects.get().author == new
    limited = AuditEntry.objects.get(object_name="Old tag").details["it limited"].split(", ")
    assert sorted(limited) == sorted([f"User {new}", f"User a{NAME}", f"User z{NAME}"])
    found = AuditEntry.objects.filter(author_name=new).values_list("action", flat=True)
    assert list(found) == ["Tag created"]
    about = AuditEntry.objects.filter(object_type="user", object_name=new)
    assert set(about.values_list("action", flat=True)) == {"user created", "user deleted"}


def test_the_operation_is_in_the_log_without_the_name(deleted, admin_client):
    anonymize(admin_client, seen="8")
    entry = AuditEntry.objects.get(action="deleted account made anonymous")
    assert (entry.author_name, entry.object_name) == ("alice", str(DeletedAccount.objects.get()))
    assert entry.details == {"entries": 8}


def test_a_new_account_with_the_same_name(deleted, admin, make, admin_client):
    user = make(number=2)
    before = copies()
    assert services.number_of_copies(NAME) == 8
    page = anonymize(admin_client)
    assert "replaced in 8 entries" in page and "has the same name today" in page
    anonymize(admin_client, seen="8")
    assert copies() == before - 8
    assert Token.objects.get(name="Tool 2").created_by == NAME
    assert ManualDate.objects.get(version="2").author == NAME
    mark = Exemption.objects.get(version="2.0")
    assert (mark.author_name, mark.closing_reason) == (NAME, f"Undone by {NAME}.")
    entries = AuditEntry.objects.filter(author=user)
    assert set(entries.values_list("author_name", flat=True)) == {NAME}
    created = AuditEntry.objects.filter(action="user created", object_name=NAME)
    assert created.count() == 1

    # Then the second one leaves too: another number.
    accounts.delete_user(admin, user.pk)
    anonymize(admin_client, seen="7")
    assert copies() == 0
    first, second = map(str, DeletedAccount.objects.order_by("pk"))
    found = dict(Token.objects.values_list("name", "created_by"))
    assert found == {"Tool 1": first, "Tool 2": second} and first != second


def test_an_account_that_exists_is_never_touched(make, admin_client):
    make()
    before = everything()
    assert services.deleted_names() == [] and services.number_of_copies(NAME) == 0
    assert "Nothing has the name" in anonymize(admin_client)
    anonymize(admin_client, seen="0")
    anonymize(admin_client, seen="8")
    assert everything() == before


def test_a_number_that_changed_is_confirmed_again(deleted, admin_client):
    assert "replaced in 8 entries" in anonymize(admin_client, seen="7")
    assert not DeletedAccount.objects.exists() and NAME in everything()


@pytest.mark.parametrize("name", ["", "API: Tool", "Deleted account no. 1", "a b", "x\n", "\0"])
def test_what_is_not_the_name_of_an_account(deleted, admin_client, name):
    before = everything()
    anonymize(admin_client, name=name, seen="8")
    assert everything() == before


def test_applications_are_not_deleted_accounts(admin):
    record(Token(name="Tool"), "collection requested", None, name="web-1", kind="server")
    assert services.deleted_names() == []


def test_similar_names_are_not_touched(deleted, admin, admin_client):
    other = User(username=f"{NAME}.au", role=Role.VIEWER)
    accounts.create_user(admin, other, "fictional-password-1")
    accounts.delete_user(admin, other.pk)
    anonymize(admin_client, seen="8")
    assert services.deleted_names() == [(f"{NAME}.au", 2)]


def test_the_number_in_the_language_of_the_page():
    with translation.override("fr"):
        assert person("Deleted account no. 12") == "Compte supprimé n° 12"
        assert person("Never") == "Never"  # a username that is also a text of the application
    assert person("Deleted account no. 12") == "Deleted account no. 12"


def test_what_is_displayed_in_french(deleted, admin_client):
    choose(admin_client, "fr")
    page = anonymize(admin_client, seen="8")
    number = DeletedAccount.objects.get().pk
    assert f"anonyme : Compte supprimé n° {number}." in page.replace("\xa0", " ")
    with translation.override("fr"):
        assert "compte supprimé" in tr(Exemption.objects.get().closing_reason).replace("\xa0", " ")


def test_the_same_numbers_as_the_confirmation(deleted, admin, make):
    user = make(number=2)
    delete_a_tag_of(user, admin, "New tag")
    for name, number in services.deleted_names():
        assert number == services.number_of_copies(name) == 8


def test_number_of_queries(admin, admin_client, django_assert_max_num_queries):
    for number in range(30):
        user = User(username=f"person-{number}", role=Role.VIEWER)
        accounts.create_user(admin, user, "fictional-password-1")
        if number % 2:
            accounts.delete_user(admin, user.pk)
    with django_assert_max_num_queries(15):
        assert "person-29" in admin_client.get("/users/deleted/").content.decode()


def test_all_or_nothing(deleted, admin_client, monkeypatch):
    def broken(*args):
        raise RuntimeError("at the end")

    monkeypatch.setattr(services, "record", broken)
    with pytest.raises(RuntimeError):
        anonymize(admin_client, seen="8")
    assert copies() == 8 and not DeletedAccount.objects.exists()


@pytest.mark.django_db(transaction=True)
def test_somebody_writes_at_the_same_time(deleted, admin_client):
    """A row that is not saved yet cannot be seen: it would keep the name."""
    ready, end = Event(), Event()

    def write():
        try:
            with transaction.atomic():
                record(None, "test", None, name=NAME, kind="user")
                ready.set()
                end.wait(10)
        finally:
            connection.close()

    with ThreadPoolExecutor(1) as pool:
        other = pool.submit(write)
        assert ready.wait(10)
        page = anonymize(admin_client, seen="8")
        end.set()
        other.result()
    assert "Nothing was changed" in page and copies() == 9
    assert "is now anonymous" in anonymize(admin_client, seen="9") and copies() == 0


@pytest.mark.django_db(transaction=True)
def test_postgresql_cleans_a_table_at_the_same_time(deleted, admin_client):
    """The lock of its automatic VACUUM, for longer than one try."""
    ready = Event()

    def clean():
        try:
            with transaction.atomic(), connection.cursor() as cursor:
                cursor.execute("LOCK TABLE audit_auditentry IN SHARE UPDATE EXCLUSIVE MODE")
                ready.set()
                sleep(0.9)
        finally:
            connection.close()

    with ThreadPoolExecutor(1) as pool:
        other = pool.submit(clean)
        assert ready.wait(10)
        assert "is now anonymous" in anonymize(admin_client, seen="8")
        other.result()


# Export


def test_export_of_an_account(deleted, make, admin, admin_client):
    """What a former account of the same name did is not in it."""
    user = make(number=2)
    user.tags.set([Tag.objects.create(name="Web")])
    accounts.set_temporary_password(admin, user.pk, "fictional-password-2")
    user.refresh_from_db()
    response = admin_client.post(f"/users/{user.pk}/export/")
    assert response["Content-Type"] == "application/json"
    delete_a_tag_of(user, admin, "New tag")
    response = admin_client.post(f"/users/{user.pk}/export/")
    data = json.loads(response.content)
    assert re.search(
        r'filename="account_bob\.example_example\.com_[\d-]+\.json"', str(response.headers)
    )
    assert "no-store" in response["Cache-Control"]
    data = json.loads(response.content)
    assert data["account"]["username"] == NAME and data["account"]["tags"] == ["Web"]
    assert [row["object"] for row in data["actions"]] == ["Tag 2"]
    assert [row["action"] for row in data["actions_on_the_account"]] == [
        "user created",
        "temporary password set",
        "data of the account exported",
        "tag deleted",
    ]
    # The other accounts that the deleted tag limited are not the ones of this person.
    assert data["actions_on_the_account"][-1]["details"]["it limited"] == f"User {NAME}"
    assert [row["version"] for row in data["marks"]] == ["2.0"]
    assert [row["server"] for row in data["jobs"]] == ["web-2"]
    assert [row["name"] for row in data["api_tokens"]] == ["Tool 2"]
    assert [row["version"] for row in data["dates_entered"]] == ["2"]
    text = response.content.decode()
    token = Token.objects.get(name="Tool 2")
    for secret in (user.password, "pbkdf2", "argon2", "fictional", token.digest, token.start):
        assert secret not in text
    entry = AuditEntry.objects.filter(action="data of the account exported").first()
    assert (entry.author_name, entry.object_name, entry.details) == ("alice", NAME, {})


def test_what_an_account_did_on_itself_is_there_once(make, admin_client):
    user = make()
    accounts.change_own_password(user, "fictional-password-3")
    data = json.loads(admin_client.post(f"/users/{user.pk}/export/").content)
    found = [row["action"] for row in [*data["actions"], *data["actions_on_the_account"]]]
    assert found.count("password changed") == 1


def test_every_field_of_an_account_is_in_the_file_or_left_out_on_purpose(make, admin_client):
    data = json.loads(admin_client.post(f"/users/{make().pk}/export/").content)
    fields = {field.name for field in User._meta.get_fields()}
    assert fields - set(data["account"]) == {"id", "password"}


def test_only_with_a_form(make, admin_client):
    """A download writes an entry, and a link could ask for it from another site."""
    for url in (f"/users/{make().pk}/export/", "/users/deleted/anonymize/"):
        assert admin_client.get(url).status_code == 405


# Sessions


def test_expired_sessions_are_deleted(admin_client):
    now = timezone.now()
    for key, moment in (("old", now - timedelta(minutes=1)), ("open", now + timedelta(hours=1))):
        Session.objects.create(session_key=key, session_data="", expire_date=moment)
    before = Session.objects.count()
    call_all(OFTEN)
    assert not Session.objects.filter(session_key="old").exists()
    assert Session.objects.count() == before - 1
    assert admin_client.get("/users/").status_code == 200  # still logged in


# Every place where a name is copied


def test_every_field_that_can_have_a_username_is_known():
    """A new table that copies a name must be added to `privacy.services` and docs/privacy.md."""
    words = re.compile(r"author|user|_by(_name)?$|person|owner")
    found = {
        f"{model._meta.label_lower}.{field.name}"
        for model in apps.get_models()
        if model._meta.app_label not in ("auth", "sessions", "contenttypes")
        for field in model._meta.get_fields()
        if isinstance(field, TEXT) and words.search(field.name)
    }
    assert found == {
        "accounts.user.username",
        "audit.auditentry.author",  # a link: empty once the account is deleted
        "audit.auditentry.author_name",
        "exemptions.exemption.author",
        "exemptions.exemption.author_name",
        "api.token.created_by",
        "jobs.job.requested_by",
        "lifecycle.manualdate.author",
        "inventory.server.decommissioned_by",
        "inventory.server.decommissioned_by_name",
        "inventory.sshprofile.username",  # accounts on the servers and on the proxy
        "config_store.outboundproxy.username",
    }


def test_the_logs_of_every_container_have_a_maximum_size(settings):
    text = (settings.BASE_DIR / "compose.yaml").read_text()
    assert "options: { max-size: 10m, max-file: " in text
    services_ = text.partition("\nservices:\n")[2].partition("\nnetworks:\n")[0]
    for block in re.split(r"\n  (?=\w+:\n)", "\n" + services_)[1:]:
        assert "logging: *logging" in block or "*app" in block, block[:20]


def test_a_name_that_looks_like_an_account_is_not_changed(admin, admin_client):
    """An API token or a notification can have ", User x" in its name."""
    tag, day = Tag.objects.create(name="Old tag"), timezone.now().date() + timedelta(days=9)
    token = Token(name="Tool, User carol, last", role=Role.VIEWER, created_by="", expires_on=day)
    token.renew()
    token.save()
    token.tags.add(tag)
    real = User.objects.create(username="dave", role=Role.VIEWER)
    real.tags.add(tag)
    admin_client.post(f"/tags/{tag.pk}/delete/")
    entry = AuditEntry.objects.get(object_name="Old tag")
    assert entry.details["it limited"] == "API token Tool; User carol; last, User dave"
    accounts.delete_user(admin, real.pk)
    assert [name for name, _ in services.deleted_names()] == ["dave"]
    assert services.number_of_copies("carol") == 0
    number = services.number_of_copies("dave")
    new = services.make_anonymous(admin, "dave", number)
    entry.refresh_from_db()
    assert entry.details["it limited"] == f"API token Tool; User carol; last, User {new}"
