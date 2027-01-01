"""The permission table, URL by URL. A new page must be added here."""

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import RequestFactory
from django.urls import URLPattern, get_resolver, reverse
from django.utils import timezone

from accounts.access import AccessMiddleware
from accounts.roles import Role
from api.models import Token
from catalog.models import Component
from discovery.models import Suggestion
from exemptions.models import Exemption
from inventory.models import Server, SSHProfile, Tag
from jobs.models import Job
from notify.models import Contact

EVERYONE = ["anonymous", Role.VIEWER, Role.MANAGER, Role.ADMIN]
USERS = EVERYONE[1:]
MANAGERS = [Role.MANAGER, Role.ADMIN]
ADMINS = [Role.ADMIN]

ACCESS = {
    "health": EVERYONE,
    "login": EVERYONE,
    "set_language": EVERYONE,
    "set_theme": EVERYONE,
    "home": USERS,
    "logout": USERS,
    "password_change": USERS,
    "user_list": ADMINS,
    "user_create": ADMINS,
    "user_edit": ADMINS,
    "user_password": ADMINS,
    "user_unlock": ADMINS,
    "user_delete": ADMINS,
    "user_export": ADMINS,
    "user_deleted_list": ADMINS,
    "user_anonymize": ADMINS,
    "audit_list": ADMINS,
    "audit_download": ADMINS,
    "audit_retention": ADMINS,
    "internet_access": ADMINS,
    "server_list": USERS,
    "server_detail": USERS,
    "change_list": USERS,
    "software_list": USERS,
    "software_detail": USERS,
    "cve_list": USERS,
    "cve_detail": USERS,
    "calendar": USERS,
    "dashboard_eol": USERS,
    "dashboard_export": USERS,
    "dashboard_server": USERS,
    "dashboard_pins": USERS,
    "dashboard_places": USERS,
    "dashboard_history": USERS,
    "server_admin": ADMINS,
    "server_create": ADMINS,
    "server_bulk": ADMINS,
    "server_edit": ADMINS,
    "server_delete": ADMINS,
    "server_decommission": ADMINS,
    "server_return": ADMINS,
    "server_test": MANAGERS,
    "server_collect": MANAGERS,
    "collect_many": MANAGERS,
    "eol_list": ADMINS,
    "cve_data": ADMINS,
    "cve_import": ADMINS,
    "installation_cves": USERS,
    "installation_mark": MANAGERS,
    "installation_close": ADMINS,
    "exemption_undo": MANAGERS,
    "eol_import": ADMINS,
    "eol_confirm": ADMINS,
    "eol_automatic": ADMINS,
    "eol_match": ADMINS,
    "eol_date_add": ADMINS,
    "eol_date_delete": ADMINS,
    "job_list": MANAGERS,
    "job_restart": MANAGERS,
    "nvdproduct_list": ADMINS,
    "nvdproduct_match": ADMINS,
    "nvdproduct_automatic": ADMINS,
    "schedule_list": ADMINS,
    "schedule_edit": ADMINS,
    "schedule_run": ADMINS,
    "nvd_data": ADMINS,
    "score_data": ADMINS,
    "score_import": ADMINS,
    "nvd_import": ADMINS,
    "host_key_list": ADMINS,
    "server_approve": ADMINS,
    "tag_list": ADMINS,
    "tag_create": ADMINS,
    "tag_edit": ADMINS,
    "tag_delete": ADMINS,
    "component_list": ADMINS,
    "suggestion_list": ADMINS,
    "suggestion_ignore": ADMINS,
    "suggestion_servers": ADMINS,
    "suggestion_declare": ADMINS,
    "component_create": ADMINS,
    "component_edit": ADMINS,
    "component_delete": ADMINS,
    "profile_list": ADMINS,
    "profile_create": ADMINS,
    "profile_edit": ADMINS,
    "profile_delete": ADMINS,
    "webhook_list": ADMINS,
    "system_state": ADMINS,
    "system_backup": ADMINS,
    "backup_list": ADMINS,
    "backup_run": ADMINS,
    "backup_settings": ADMINS,
    "update_state": ADMINS,
    "webhook_address": ADMINS,
    "contact_create": ADMINS,
    "contact_edit": ADMINS,
    "contact_test": ADMINS,
    "contact_delete": ADMINS,
    "notification_new": ADMINS,
    "notification_create": ADMINS,
    "notification_edit": ADMINS,
    "notification_test": ADMINS,
    "notification_delete": ADMINS,
    "token_list": ADMINS,
    "token_create": ADMINS,
    "token_edit": ADMINS,
    "token_revoke": ADMINS,
    "webhook_messages": ADMINS,
    "webhook_send": ADMINS,
}


# Pages for the applications: see tests/test_api.py, which tries them with each token.
API = {
    "api_servers",
    "api_server",
    "api_components",
    "api_cves",
    "api_cve",
    "api_software",
    "api_software_servers",
    "api_collections",
    "api_job",
    "api_unknown",
}
# For the supervision tools: see tests/test_supervision.py.
SUPERVISION = {"api_status"}


def url_of(name, make_user):
    """URL of a page, with the object it needs."""
    kind, _, action = name.partition("_")
    if name == "dashboard_export":
        return reverse(name, args=["software"])
    if name == "notification_create":
        return reverse(name, args=["cve"])
    if action not in {
        "detail",
        "edit",
        "delete",
        "password",
        "unlock",
        "test",
        "approve",
        "collect",
        "restart",
        "run",
        "match",
        "date_add",
        "cves",
        "mark",
        "close",
        "undo",
        "date_delete",
        "rules",
        "revoke",
        "export",
        "send",
        "decommission",
        "return",
        "declare",
    }:
        return reverse(name)
    if name == "backup_run":
        return reverse(name)
    if name == "cve_detail":
        return reverse(name, args=["CVE-2026-0001"])
    if kind == "schedule":
        return reverse(name, args=[Job.Type.EOL_IMPORT])
    if kind == "user":
        target = make_user("target")
    elif kind == "server":
        target = Server.objects.create(name="web-1", address="192.0.2.1")
    elif kind == "token":
        target = Token.objects.create(name="Tool", expires_on="2099-01-01")
    elif kind in ("webhook", "contact", "notification"):
        target = Contact.objects.create(name="Chat", place="chat.example.com")
        if action == "send":
            target = target.deliveries.create(title="x", state="failed")
        elif kind == "notification":
            target = target.notifications.create(name="Mine", template="cve")
    elif kind == "suggestion":
        target = Suggestion.objects.create(kind="package", name="nginx")
    elif kind == "tag":
        target = Tag.objects.create(name="Web")
    elif kind == "job":
        server = Server.objects.create(name="web-1", address="192.0.2.1")
        target = Job.objects.create(type="collect", server=server, status="failed")
    elif kind == "exemption":
        target = Exemption.objects.create(
            component=Component.objects.create(name="OpenSSH"),
            cve="CVE-2026-0001",
            state=[],
            created_at=timezone.now(),
        )
    elif kind == "installation":
        server = Server.objects.create(name="web-1", address="192.0.2.1")
        dates = {"first_seen": timezone.now(), "last_seen": timezone.now()}
        target = server.installations.create(
            component=Component.objects.create(name="OpenSSH"), version="1", **dates
        )
    elif kind in ("software", "component", "eol", "nvdproduct"):
        target = Component.objects.create(name="OpenSSH")
        if action == "date_delete":
            values = {"version": "9.2", "eol_date": "2030-01-01", "entered_at": timezone.now()}
            target = target.manual_dates.create(author="bob", **values)
    else:
        target = SSHProfile.objects.create(name="Main", username="guard")
    return reverse(name, args=[target.pk])


def patterns(entries):
    for entry in entries:
        if isinstance(entry, URLPattern):
            yield entry
        else:
            yield from patterns(entry.url_patterns)


def test_every_url_is_in_the_table():
    assert sorted(p.name for p in patterns(get_resolver().url_patterns)) == sorted(
        [*ACCESS, *API, *SUPERVISION]
    )


@pytest.mark.parametrize("method", ["get", "post"])
@pytest.mark.parametrize("who", EVERYONE)
@pytest.mark.parametrize("name", ACCESS)
def test_access(client, make_user, name, who, method):
    url = url_of(name, make_user)
    if who != "anonymous":
        client.force_login(make_user("visitor", who))
    response = getattr(client, method)(url)

    to_login = response.status_code == 302 and response["Location"].startswith("/login/?next=")
    if who in ACCESS[name]:
        assert response.status_code in (200, 302, 405)
        assert not to_login
    elif who == "anonymous":
        assert to_login
    else:
        assert response.status_code == 403
        assert b"Access denied" in response.content


def test_view_without_role_is_refused():
    def forgotten(request):
        raise AssertionError("must not run")

    with pytest.raises(ImproperlyConfigured, match="forgotten declares no role"):
        AccessMiddleware(None).process_view(RequestFactory().get("/"), forgotten, [], {})


@pytest.mark.django_db
def test_unknown_page(client):
    response = client.get("/missing/")
    assert response.status_code == 404
    assert b"Page not found" in response.content


@pytest.mark.parametrize("name", [n for n in ACCESS if n not in ("health", "login")])
def test_temporary_password_only_opens_the_password_page(client, make_user, name):
    user = make_user("newcomer", Role.ADMIN, must_change_password=True)
    client.force_login(user)
    response = client.get(url_of(name, make_user))
    if name == "password_change":
        assert response.status_code == 200
    elif name in ("logout", "set_language", "set_theme"):  # a form of the header
        assert response.status_code == 405
    else:
        assert (response.status_code, response["Location"]) == (302, "/account/password/")
