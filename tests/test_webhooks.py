"""Contact points: what is accepted, what is sent, and what is never shown."""

import json
import logging
import time
from contextlib import suppress
from datetime import timedelta

import pytest
from django.core.management import CommandError, call_command
from django.utils import timezone

from audit.models import AuditEntry
from config.crypto import decrypt, encrypt
from config_store import addresses, internet
from config_store.internet import Busy, InternetError, Refused, Unclear
from config_store.models import OutboundProxy
from jobs.models import Job
from jobs.services import run_next
from notify import rules, sender, services
from notify.models import Contact, Delivery

from .https_server import HTTPSServer, Proxy, read_head, write_certificate

URL = "https://chat.example.com/hooks/fictional-token"
FORM = {"name": "Chat", "is_enabled": "on", "method": "POST", "format": "json", "url": URL}
FORM |= {"body": '{"text": "{{ title }}"}', "uses_proxy": "on"}
HEADERS = "Authorization: Bearer fictional-header"
SECRETS = ["fictional-token", "fictional-header", "fictional-key"]

# Rules


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (URL, ("chat.example.com", 443, "/hooks/fictional-token")),
        (" https://Chat.example.com:8443 ", ("chat.example.com", 8443, "/")),
        ("https://192.0.2.1/a?b=c%20d", ("192.0.2.1", 443, "/a?b=c%20d")),
    ],
)
def test_addresses(text, expected):
    address = rules.parse_url(text)
    assert (address.host, address.port, address.path) == expected


@pytest.mark.parametrize(
    "text",
    [
        "http://chat.example.com/",
        "chat.example.com/",
        "https://",
        "https://bob@chat.example.com/",
        "https://bob:x@chat.example.com/",
        "https://chat.example.com:0/",
        "https://chat.example.com:99999/",
        "https://chat.example.com/#part",
        "https://chat.example.com/a b",
        "https://chat.example.com/a\r\nX: y",
        "https://chät.example.com/",
        "https://a_b;c/",
        "file:///etc/passwd",
        "https://chat.example.com/" + "a" * 2000,
    ],
)
def test_wrong_addresses(text):
    with pytest.raises(ValueError):
        rules.parse_url(text)


def test_headers():
    text = "Authorization: Bearer a:b\r\n\r\n X-Title :  x \n"
    assert rules.parse_headers(text) == {"Authorization": "Bearer a:b", "X-Title": "x"}
    assert rules.parse_headers("") == {}


@pytest.mark.parametrize(
    "text",
    [
        "no colon hidden",
        "Bad Name: hidden",
        "X-Empty:",
        "X: hiddén",
        "X: hidden\0",
        "Host: hidden",
        "content-length: 3",
        "Transfer-Encoding: chunked",
        "Content-Type: hidden",
        "X: hidden\nx: hidden",
        "\n".join(f"X-{number}: hidden" for number in range(21)),
    ],
)
def test_wrong_headers(text):
    with pytest.raises(ValueError) as caught:
        rules.parse_headers(text)
    assert "hidden" not in str(caught.value)


def test_a_value_never_adds_a_field():
    values = dict.fromkeys(rules.VARIABLES, "x") | {"title": '", "channel": "other\\\n'}
    body = rules.render('{"a": ["{{title}} {{ count }}", 1, null]}', "json", values)
    assert json.loads(body) == {"a": [values["title"] + " x", 1, None]}
    # A value that looks like a variable is not replaced.
    values["title"] = "{{ secret }}"
    assert rules.render("{{ title }}", "text", values) == b"{{ secret }}"


@pytest.mark.parametrize(
    ("template", "format_", "error"),
    [
        ('{"text": "{{ titel }}"}', "json", "does not exist: titel"),
        ('{"text": {{ title }}}', "json", "not valid JSON"),
        ("{text}", "json", "not valid JSON"),
        ('{"a": [{"{{ title }}": 1}]}', "json", "name of a field"),
        ("[" * 5000, "json", "not valid JSON"),
        ("[" * 940 + "]" * 940, "json", None),
        ('{"a": NaN}', "json", "not valid JSON"),
        ('{"a": 1e999}', "json", "not valid JSON"),
        (r'{"a": "\u007b\u007b foo }}"}', "json", "does not exist: foo"),
        ('{"a": "{{ title"}', "json", "not complete"),
        ("{{" * 10_000, "text", "not complete"),
        (" ", "text", "empty"),
        ("x" * 100_001, "text", "too long"),
    ],
)
def test_wrong_messages(template, format_, error):
    started = time.monotonic()
    with pytest.raises(ValueError, match=error) if error else suppress(ValueError):
        rules.check_template(template, format_)
    assert time.monotonic() - started < 1


def test_a_value_is_not_a_mention():
    assert rules.plain("<!channel> @here\n<https://x|y>\x00") == "‹!channel› ＠here ‹https: //x|y› "
    assert rules.plain("[a](https://x)") == "［a］(https: //x)"


def test_delays():
    assert [rules.next_delay(tries) for tries in (1, 5, 6)] == [
        timedelta(minutes=1),
        timedelta(hours=6),
        None,
    ]


# Form


@pytest.fixture
def stored(admin_client):
    data = FORM | {"headers": HEADERS, "secret": "fictional-key"}
    assert admin_client.post("/webhooks/contacts/new/", data).status_code == 302
    AuditEntry.objects.all().delete()
    return Contact.objects.get()


def shown(**fields):
    """The form of a stored contact, as a page that displays its site sends it."""
    return FORM | {"shown_site": "chat.example.com"} | fields


def without(form, *names):
    return {name: value for name, value in form.items() if name not in names}


def test_secrets_are_encrypted_and_never_displayed(admin_client, stored, caplog):
    caplog.set_level(logging.DEBUG)
    assert decrypt(stored.encrypted_url) == URL
    assert decrypt(stored.encrypted_headers) == HEADERS
    assert stored.place == "chat.example.com"
    data = shown(headers=HEADERS, secret="fictional-key", body="wrong")
    answers = [
        admin_client.get("/webhooks/"),
        admin_client.get(f"/webhooks/contacts/{stored.pk}/"),
        admin_client.post(f"/webhooks/contacts/{stored.pk}/", data),  # with an error
        admin_client.post("/webhooks/contacts/new/", data),
        admin_client.get("/audit/"),
    ]
    raw = " ".join(str(vars(stored)) for stored in Contact.objects.all())
    for text in (*(answer.content.decode() for answer in answers), caplog.text, raw):
        assert not [secret for secret in SECRETS if secret in text]


def test_what_is_left_empty_is_kept(admin_client, stored):
    url = f"/webhooks/contacts/{stored.pk}/"
    assert admin_client.post(url, without(shown(name="Other"), "url")).status_code == 302
    after = Contact.objects.get()
    assert after.name == "Other"
    for name in ("url", "headers", "secret"):
        assert getattr(after, f"encrypted_{name}") == getattr(stored, f"encrypted_{name}")
    assert AuditEntry.objects.get().details == {"name": ["Chat", "Other"]}


def test_secrets_are_never_sent_to_another_site(admin_client, stored):
    url = f"/webhooks/contacts/{stored.pk}/"
    other = shown(url="https://other.example.com/x")
    page = admin_client.post(url, other).content.decode()
    assert page.count("The site has changed") == 2
    port = shown(url="https://chat.example.com:8443/x")
    assert admin_client.post(url, port).content.decode().count("The site has changed") == 2
    assert Contact.objects.get().encrypted_url == stored.encrypted_url
    # The same site keeps them.
    assert admin_client.post(url, shown(url=URL + "2")).status_code == 302
    assert Contact.objects.get().encrypted_headers == stored.encrypted_headers
    data = other | {"headers": "X-Key: new", "remove_secret": "on"}
    assert admin_client.post(url, data).status_code == 302
    after = Contact.objects.get()
    assert decrypt(after.encrypted_headers) == "X-Key: new" and after.encrypted_secret == ""
    details = AuditEntry.objects.first().details
    assert details["site"] == ["chat.example.com", "other.example.com"]
    assert (details["address"], details["headers"], details["secret"]) == ("set", "set", "removed")


def test_a_page_that_is_too_old_never_sends_a_secret_elsewhere(admin_client, stored):
    """Another admin changed the site since this page was displayed."""
    Contact.objects.update(place="other.example.com", encrypted_headers="", encrypted_secret="")
    data = without(shown(headers="Authorization: Bearer for-chat"), "url")
    url = f"/webhooks/contacts/{stored.pk}/"
    for one in (data, without(data, "shown_site")):
        assert "was changed meanwhile" in admin_client.post(url, one).content.decode()
    assert Contact.objects.get().encrypted_headers == ""


def test_a_new_authority_asks_for_the_secrets_again(admin_client, stored, tmp_path):
    pem = write_certificate(tmp_path / "site.pem", "chat.example.com").read_text()
    authority = pem.split("-----BEGIN PRIVATE")[0]
    url = f"/webhooks/contacts/{stored.pk}/"
    page = admin_client.post(url, without(shown(ca_certificate=authority), "url"))
    assert page.content.decode().count("The certificate authority has changed") == 3
    data = shown(ca_certificate=authority, headers=HEADERS, secret="fictional-key")
    assert admin_client.post(url, data).status_code == 302
    data = without(shown(ca_certificate=authority), "url")  # then it is kept as the rest
    assert admin_client.post(url, data).status_code == 302


def test_a_key_written_in_the_message_is_not_logged(admin_client, stored):
    body = '{"key": "fictional-key", "text": "{{ title }}"}'
    assert (
        admin_client.post(f"/webhooks/contacts/{stored.pk}/", shown(body=body)).status_code == 302
    )
    data = FORM | {"name": "New", "body": body}
    assert admin_client.post("/webhooks/contacts/new/", data).status_code == 302
    assert "fictional-key" not in str(list(AuditEntry.objects.values_list("details", flat=True)))
    assert AuditEntry.objects.last().details == {"address": "set", "message": "changed"}


def test_an_error_report_never_has_the_secrets(admin_client, stored):
    request = admin_client.post(f"/webhooks/contacts/{stored.pk}/", shown(name="")).wsgi_request
    assert request.sensitive_post_parameters == "__ALL__"


@pytest.mark.parametrize(
    ("change", "error"),
    [
        ({"ca_certificate": "é"}, "not a certificate"),
        ({"url": ""}, "This field is required"),
        ({"url": "http://chat.example.com/"}, "Only https:// is accepted"),
        ({"headers": "Host: x"}, "written by the application"),
        ({"body": '{"text": "{{ secret }}"}'}, "The message uses it"),
        ({"body": "{{ title }}"}, "not valid JSON"),
        ({"ca_certificate": "x"}, "not a certificate"),
        ({"ca_certificate": "-----BEGIN PRIVATE KEY-----"}, "private key"),
    ],
)
def test_wrong_forms(admin_client, change, error):
    page = admin_client.post("/webhooks/contacts/new/", FORM | change).content.decode()
    assert error in page and not Contact.objects.exists()


def test_the_backup_check_knows_the_contacts(stored, settings, capsys):
    call_command("check_secrets")
    settings.ENCRYPTION_KEYS = ["A" * 43 + "="]
    with pytest.raises(CommandError):
        call_command("check_secrets")
    assert "Contact point Chat: cannot be read" in capsys.readouterr().err


# Sending


class Site(HTTPSServer):
    """Keeps the bodies too."""

    def handle(self, client):
        with self.context.wrap_socket(client, server_side=True) as secure:
            head = read_head(secure)
            head, _, body = head.partition("\r\n\r\n")
            length = next(
                int(line.split(":")[1])
                for line in head.splitlines()
                if line.lower().startswith("content-length")
            )
            body = body.encode("latin-1")
            while len(body) < length:
                body += secure.recv(65536)
            self.requests.append((head, body.decode()))
            for part in self.reply:
                secure.sendall(part)


def answer(status):
    return [f"HTTP/1.1 {status} secret text\r\nContent-Length: 0\r\n\r\n".encode()]


@pytest.fixture
def site(tmp_path, db, monkeypatch):
    """site(status) gives a contact whose site answers with it. None: it closes the connection."""
    # The tests have no other machine: see test_addresses.py for the rule itself.
    monkeypatch.setattr(addresses, "is_refused", lambda text, own=(): False)
    certificate = write_certificate(tmp_path / "site.pem", "127.0.0.1")
    opened = []

    def start(status=200, **fields):
        server = Site(certificate, answer(status) if status else [])
        opened.append(server)
        authority = certificate.read_text().split("-----BEGIN PRIVATE")[0]
        values = {
            "name": f"Chat {len(opened)}",
            "place": f"127.0.0.1:{server.port}",
            "encrypted_url": encrypt(f"https://127.0.0.1:{server.port}/hook/x?y=z"),
            "encrypted_headers": encrypt(HEADERS),
            "encrypted_secret": encrypt("fictional-key"),
            "ca_certificate": authority,
            "body": '{"text": "{{ title }}\\n{{ text }}", "key": "{{ secret }}", "u": "{{ url }}"}',
        }
        return server, Contact.objects.create(**(values | fields))

    yield start
    for server in opened:
        server.close()


def message(contact, **fields):
    values = {"event": "cve", "title": "Title", "text": 'A "quoted" é\nline', "path": "/cves/"}
    return contact.deliveries.create(**(values | fields))


def work():
    services.request_due()
    while run_next():
        pass


def test_a_message_is_sent(site, settings, caplog):
    caplog.set_level(logging.DEBUG)
    server, contact = site()
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert (delivery.state, delivery.tries, delivery.message) == ("sent", 1, "")
    [(head, body)] = server.requests
    assert head.splitlines()[0] == "POST /hook/x?y=z HTTP/1.1"
    assert "Content-Type: application/json" in head and HEADERS in head
    assert json.loads(body) == {
        "text": 'Title\nA "quoted" é\nline',
        "key": "fictional-key",
        "u": f"https://{settings.SITE_HOST}/cves/",
    }
    job = Job.objects.get()
    assert (job.status, job.message) == ("done", "Messages sent: 1.")
    assert not [secret for secret in SECRETS if secret in caplog.text]
    work()  # it is not sent again
    assert len(server.requests) == 1


def test_text_with_put(site):
    server, contact = site(method="PUT", format="text", body="{{ title }}: {{ count }}")
    message(contact, count=3)
    work()
    head, body = server.requests[0]
    assert head.startswith("PUT ") and "Content-Type: text/plain; charset=utf-8" in head
    assert body == "Title: 3"


@pytest.mark.parametrize("status", [429, 503])
def test_a_site_that_is_busy_is_tried_again(site, status):
    server, contact = site(status)
    delivery = message(contact)
    before = timezone.now()
    for tries in range(1, 7):
        work()
        delivery.refresh_from_db()
        assert delivery.tries == tries == len(server.requests)
        assert f"status {status}" in delivery.message and "secret text" not in delivery.message
        work()  # not before its time
        assert len(server.requests) == tries
        if tries < 6:
            assert delivery.state == "waiting" and delivery.next_try_at > before
            Delivery.objects.update(next_try_at=timezone.now())
    assert delivery.state == "failed" and delivery.finished_at


@pytest.mark.parametrize("status", [301, 400, 401, 404, 410])
def test_a_refusal_is_final(site, status):
    server, contact = site(status)
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert delivery.state == "failed" and len(server.requests) == 1
    assert Job.objects.get().status == "failed"


@pytest.mark.parametrize("status", [None, 500, 502, 504])
def test_a_message_that_was_perhaps_received_is_not_sent_twice(site, status):
    server, contact = site(status)
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert delivery.state == "unclear" and "perhaps received" in delivery.message
    work()
    assert len(server.requests) == 1


def test_nothing_is_sent_to_a_site_that_is_not_proved(site):
    server, contact = site(ca_certificate="")
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert delivery.state == "waiting" and "certificate" in delivery.message
    assert server.requests == []


def test_a_worker_that_stopped(site):
    server, contact = site()
    delivery = message(contact, state="sending", tries=1)
    work()
    delivery.refresh_from_db()
    assert delivery.state == "unclear" and server.requests == []


def test_a_disabled_contact_only_sends_tests(site, admin):
    server, contact = site(is_enabled=False)
    message(contact)
    work()
    assert server.requests == [] and not Job.objects.exists()
    assert services.send_test(admin, contact)
    work()
    assert len(server.requests) == 1


def test_the_proxy_is_optional(site):
    server, contact = site()
    proxy = Proxy(server.port)
    OutboundProxy.objects.create(address=f"http://127.0.0.1:{proxy.port}")
    message(contact)
    work()
    assert len(proxy.requests) == 1 and "fictional" not in proxy.requests[0]
    Contact.objects.update(uses_proxy=False)
    message(contact)
    work()
    assert len(proxy.requests) == 1 and len(server.requests) == 2
    proxy.close()
    Contact.objects.update(uses_proxy=True)
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert delivery.state == "waiting"  # never a direct attempt
    assert len(server.requests) == 2


def test_an_old_message_is_not_sent(site):
    server, contact = site()
    delivery = message(contact, asked_at=timezone.now() - timedelta(hours=25))
    work()
    delivery.refresh_from_db()
    assert delivery.state == "failed" and "more than one day" in delivery.message
    assert server.requests == [] and Job.objects.get().status == "failed"


def test_an_unreadable_secret(site, settings):
    server, contact = site()
    delivery = message(contact)
    settings.ENCRYPTION_KEYS = ["A" * 43 + "="]
    work()
    delivery.refresh_from_db()
    assert delivery.state == "failed" and "enter them again" in delivery.message
    assert server.requests == []


def test_one_job_does_not_last_too_long(site, monkeypatch):
    server, contact = site()
    message(contact), message(contact)
    with monkeypatch.context() as patch:
        patch.setattr(sender, "MAX_SECONDS", 0)
        services.request_due()
        run_next()
    assert Delivery.objects.filter(state="waiting").count() == 2
    work()
    assert len(server.requests) == 2


@pytest.mark.parametrize(
    ("status", "error"),
    [(503, Busy), (500, Unclear), (404, Refused), (302, Refused), (None, Unclear)],
)
def test_the_kind_of_failure(site, status, error):
    server, contact = site(status)
    address = rules.parse_url(f"https://127.0.0.1:{server.port}/")
    with pytest.raises(InternetError) as caught:
        options = {"seconds": 5, "ca_certificate": contact.ca_certificate}
        internet.send(address, "POST", {}, b"x", None, **options)
    assert type(caught.value) is error


# Test message


def test_the_test_message(admin_client, site):
    server, contact = site()
    for expected in ("Test message requested", "a test message already waits"):
        page = admin_client.post(f"/webhooks/contacts/{contact.pk}/test/", follow=True)
        assert expected in page.content.decode()
    assert AuditEntry.objects.filter(action="test message requested").count() == 1
    work()
    assert "Nothing has to be done" in server.requests[0][1]
    page = admin_client.get("/webhooks/").content.decode()
    assert "Sent</span>" in page and "Test message." in page


def test_a_test_that_fails_is_not_tried_again(admin, site):
    server, contact = site(503)
    services.send_test(admin, contact)
    work()
    assert contact.deliveries.get().state == "failed"


def test_delete(admin_client, stored):
    message(stored)
    assert admin_client.post(f"/webhooks/contacts/{stored.pk}/delete/").status_code == 302
    assert not Contact.objects.exists() and not Delivery.objects.exists()


def test_a_contact_deleted_during_the_sending(site, monkeypatch):
    _, contact = site()
    message(contact)
    monkeypatch.setattr(sender, "_send", lambda delivery: Contact.objects.all().delete())
    work()
    assert Job.objects.get().status == "done"


def test_the_agent_is_sent_once(site):
    server, contact = site(encrypted_headers=encrypt("user-agent: mine"))
    message(contact)
    work()
    assert server.requests[0][0].lower().count("user-agent") == 1
