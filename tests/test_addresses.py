"""Where the messages of a contact point can never go (NOT-1)."""

import ipaddress
import socket

import pytest

from config_store import addresses, internet
from config_store.internet import InternetError, Refused, send
from config_store.models import OutboundProxy
from notify.models import Contact
from notify.rules import parse_url

from .test_webhooks import FORM, message, site, work  # noqa: F401

REFUSED = [
    "127.0.0.1",
    "127.9.9.9",
    "0.0.0.0",
    "0.1.2.3",
    "169.254.169.254",
    "224.0.0.1",
    "::1",
    "::",
    "fe80::1",
    "fe80::1%eth0",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::127.0.0.1",
    "64:ff9b::7f00:1",
    "2002:7f00:1::",
    "2001:0:c000:201::80ff:fffe",  # Teredo hides 127.0.0.1
    "64:ff9b:1::7f00:1",
    "64:ff9b:1:7f00:0:100::",
    "::ffff:0:7f00:1",
]
ACCEPTED = ["10.1.2.3", "172.16.0.5", "192.168.1.10", "192.0.2.1", "fd00::5", "2001:db8::1"]
ACCEPTED += ["::ffff:192.168.1.10"]
RULE = addresses.is_refused

ROUTES = """Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t010012AC\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t000012AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
eth1\t0000010A\t010012AC\t0003\t0\t0\t0\t0000FFFF\t0\t0\t0
"""
ZERO = "0" * 32
ROUTES_V6 = f"""fd000000000000000000000000000000 40 {ZERO} 00 {ZERO} 00000100 1 0 00000001 eth0
{ZERO} 00 {ZERO} 00 fd000000000000000000000000000001 00000400 1 0 00000003 eth0
"""


@pytest.mark.parametrize("text", REFUSED)
def test_refused(text):
    assert addresses.is_refused(text)


@pytest.mark.parametrize("text", ACCEPTED)
def test_a_private_network_is_accepted(text):
    assert not addresses.is_refused(text)


def test_only_the_networks_without_a_gateway_are_those_of_the_stack():
    found = addresses.direct_networks(ROUTES, ROUTES_V6)
    assert found == [ipaddress.ip_network("172.18.0.0/16"), ipaddress.ip_network("fd00::/64")]
    assert addresses.is_refused("172.18.0.1", found)  # the machine, seen from its containers
    assert addresses.is_refused("::ffff:172.18.0.3", found)
    assert addresses.is_refused("fd00::3", found)
    assert not addresses.is_refused("10.1.2.3", found)


def test_the_networks_of_this_machine_can_be_read():
    assert addresses.own_networks() is not None


@pytest.mark.parametrize("host", ["127.0.0.1", "127.1", "2130706433", "0x7f000001", "localhost"])
def test_every_way_to_write_it_is_refused_in_the_form(admin_client, host):
    page = admin_client.post("/webhooks/contacts/new/", FORM | {"url": f"https://{host}/x"})
    assert addresses.REFUSED in page.content.decode()
    assert not Contact.objects.exists()


def test_a_name_is_refused_for_one_of_its_addresses(admin_client, monkeypatch):
    monkeypatch.setattr(addresses, "resolve", lambda *args: ["192.0.2.1", "169.254.169.254"])
    page = admin_client.post("/webhooks/contacts/new/", FORM)
    assert addresses.REFUSED in page.content.decode()


def test_the_stack_is_refused_and_an_internal_site_is_not(admin_client, monkeypatch, settings):
    settings.REFUSE_OWN_NETWORKS = True
    stack = [ipaddress.ip_network("172.18.0.0/16")]
    monkeypatch.setattr(addresses, "own_networks", lambda: stack)
    monkeypatch.setattr(addresses, "machine", list)
    form = FORM | {"url": "https://db/x"}
    monkeypatch.setattr(addresses, "resolve", lambda *args: ["172.18.0.3"])
    page = admin_client.post("/webhooks/contacts/new/", form)
    assert addresses.REFUSED in page.content.decode()
    monkeypatch.setattr(addresses, "resolve", lambda *args: ["10.1.2.3"])
    assert admin_client.post("/webhooks/contacts/new/", form).status_code == 302


def test_a_name_that_is_not_known_here_can_be_saved(admin_client, monkeypatch):
    def unknown(*args):
        raise socket.gaierror

    monkeypatch.setattr(addresses, "resolve", unknown)
    assert admin_client.post("/webhooks/contacts/new/", FORM).status_code == 302


def test_a_stored_address_is_checked_at_each_sending(site, monkeypatch):  # noqa: F811
    """It may have been saved by a former version, or its name leads elsewhere since."""
    server, contact = site()
    monkeypatch.setattr(addresses, "is_refused", RULE)
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert (delivery.state, delivery.message) == ("failed", addresses.REFUSED)
    assert not server.requests and delivery.tries == 1


def test_the_name_is_only_read_once(monkeypatch):
    """The second answer of a hostile name server would be used after the check."""
    answers, contacted = [["192.0.2.1"], ["127.0.0.1"]], []

    def connect(address, *args):
        contacted.append(address)
        raise OSError

    monkeypatch.setattr(addresses, "resolve", lambda host, port, flags=0: answers.pop(0))
    monkeypatch.setattr(addresses, "written", lambda host: [])
    monkeypatch.setattr(socket, "create_connection", connect)
    with pytest.raises(InternetError, match="could not be reached"):
        send(parse_url("https://chat.example.com/x"), "POST", {}, b"", None, seconds=5)
    assert contacted == [("192.0.2.1", 443)] and len(answers) == 1


def test_a_proxy_decides_for_the_names(monkeypatch, settings, admin_client):
    settings.REFUSE_OWN_NETWORKS = True
    OutboundProxy.objects.create(address="http://192.0.2.8:3128")

    def never(host, port, flags=0):
        assert flags, "the name was asked for"
        raise socket.gaierror

    monkeypatch.setattr(addresses, "resolve", never)
    form = FORM | {"uses_proxy": "on"}
    assert admin_client.post("/webhooks/contacts/new/", form).status_code == 302
    proxy = internet.Proxy("192.0.2.8", 3128)
    monkeypatch.setattr(addresses, "resolve", lambda *args: ["127.0.0.1"])
    with pytest.raises(Refused, match="reserved range"):  # not a name
        send(parse_url("https://127.1/x"), "POST", {}, b"", proxy, seconds=5)


@pytest.mark.parametrize("content", [None, "Iface Destination\neth0 not-a-number x x x x x x\n"])
def test_networks_that_cannot_be_read_accept_nothing(
    admin_client, monkeypatch, settings, tmp_path, content
):
    settings.REFUSE_OWN_NETWORKS = True
    if content:
        (tmp_path / "missing").write_text(content)
    monkeypatch.setattr(addresses, "ROUTES", tmp_path / "missing")
    page = admin_client.post("/webhooks/contacts/new/", FORM)
    assert addresses.UNREADABLE in page.content.decode()
    monkeypatch.setattr(addresses, "ROUTES", tmp_path)  # not a file
    with pytest.raises(Refused, match="could not be read"):
        send(parse_url("https://chat.example.com/x"), "POST", {}, b"", None, seconds=5)


@pytest.mark.parametrize("host", ["a..b", f"{'a' * 64}.example.com"])
def test_a_name_that_cannot_exist_is_only_not_reached(host):
    with pytest.raises(InternetError, match="could not be reached"):
        send(parse_url(f"https://{host}/x"), "POST", {}, b"", None, seconds=5)


def test_a_wrong_answer_for_a_moment_is_tried_again(site, monkeypatch):  # noqa: F811
    _, contact = site()
    monkeypatch.setattr(addresses, "is_refused", RULE)
    monkeypatch.setattr(addresses, "written", lambda host: [])
    monkeypatch.setattr(addresses, "resolve", lambda *args: ["0.0.0.0"])
    delivery = message(contact)
    work()
    delivery.refresh_from_db()
    assert (delivery.state, delivery.message) == ("waiting", addresses.REFUSED)


def test_without_the_proxy_the_stored_address_is_checked(admin_client, monkeypatch):
    OutboundProxy.objects.create(address="http://192.0.2.8:3128")
    assert admin_client.post("/webhooks/contacts/new/", FORM).status_code == 302
    contact = Contact.objects.get()
    monkeypatch.setattr(addresses, "resolve", lambda *args: ["127.0.0.1"])
    form = FORM | {"url": "", "uses_proxy": "", "shown_site": contact.place}
    page = admin_client.post(f"/webhooks/contacts/{contact.pk}/", form)
    assert addresses.REFUSED in page.content.decode()
    contact.refresh_from_db()
    assert contact.uses_proxy


HOST = "198.51.100.254"


@pytest.fixture
def docker_desktop(monkeypatch, settings):
    """It answers to this name, and leads to what only listens on 127.0.0.1 of the machine."""
    settings.REFUSE_OWN_NETWORKS = True
    monkeypatch.setattr(addresses, "written", lambda host: [])

    def resolve(host, port, flags=0):
        if host.rstrip(".") in ("host.docker.internal", "alias.example.com"):
            return [HOST, "2001:db8:1::254"]
        if host == "chat.example.com":
            return ["192.0.2.1"]
        raise socket.gaierror(socket.EAI_NONAME, "unknown")

    monkeypatch.setattr(addresses, "resolve", resolve)


@pytest.mark.parametrize("host", ["host.docker.internal", "alias.example.com"])
def test_the_machine_of_docker_desktop_is_refused(admin_client, docker_desktop, host):
    page = admin_client.post("/webhooks/contacts/new/", FORM | {"url": f"https://{host}/x"})
    assert addresses.REFUSED in page.content.decode()
    with pytest.raises(Refused, match="this machine"):
        send(parse_url(f"https://{host}/x"), "POST", {}, b"", None, seconds=5)


@pytest.mark.parametrize("name", ["host.docker.internal.", "gateway.docker.internal."])
def test_both_networks_of_docker_desktop_are_refused(monkeypatch, name):
    def resolve(host, port, flags=0):
        if host != name:  # with its last dot: never a site of the local domain
            raise socket.gaierror(socket.EAI_NONAME, "unknown")
        return [HOST, "fe80::1%eth0", "2001:db8:1::254"]

    monkeypatch.setattr(addresses, "resolve", resolve)
    found = addresses.machine()
    assert addresses.is_refused("198.51.100.7", found)
    assert addresses.is_refused("2001:db8:1::7", found)
    assert not addresses.is_refused("192.0.2.1", found)


def test_a_dns_that_does_not_answer_says_nothing_of_the_machine(docker_desktop, monkeypatch):
    def silent(host, port, flags=0):
        raise socket.gaierror(socket.EAI_AGAIN, "later")

    monkeypatch.setattr(addresses, "resolve", silent)
    monkeypatch.setattr(addresses, "written", lambda host: [host])
    with pytest.raises(Refused, match="could not be read"):
        send(parse_url(f"https://{HOST}/x"), "POST", {}, b"", None, seconds=5)


def test_the_names_of_docker_are_only_asked_for_a_private_address(monkeypatch, settings):
    settings.REFUSE_OWN_NETWORKS = True
    monkeypatch.setattr(addresses, "machine", lambda: pytest.fail("asked"))
    internet._check(["8.8.8.8"])


def test_another_site_is_accepted_beside_docker_desktop(admin_client, docker_desktop):
    assert admin_client.post("/webhooks/contacts/new/", FORM).status_code == 302


def test_the_address_of_the_machine_written_in_the_place_of_its_name(docker_desktop, monkeypatch):
    monkeypatch.setattr(addresses, "written", lambda host: [host])
    with pytest.raises(Refused, match="this machine"):
        send(parse_url(f"https://{HOST}/x"), "POST", {}, b"", None, seconds=5)
