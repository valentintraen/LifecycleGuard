"""Where a site chosen by an admin can never be: the machine itself, and the stack (NOT-1)."""

import ipaddress
import socket
from pathlib import Path

REFUSED = "This address leads to this machine, the application or a reserved range: it is refused."
UNREADABLE = "The networks of this machine could not be read: no address can be checked."
_V4_IN_V6 = [ipaddress.ip_network(text) for text in ("::/96", "64:ff9b::/96", "::ffff:0:0:0/96")]
# A translation chosen by each network: nobody knows here where the IPv4 address is written.
_LOCAL_TRANSLATION = ipaddress.ip_network("64:ff9b:1::/48")
_THIS_HOST = ipaddress.ip_network("0.0.0.0/8")
# Docker Desktop answers to these names itself, with an address that leads to the machine, also to
# what only listens on its 127.0.0.1. Elsewhere, nobody knows them. The last dot: the name alone,
# never the one of a site of the local domain.
_MACHINE = ("host.docker.internal.", "gateway.docker.internal.")
_NO_SUCH_NAME = (socket.EAI_NONAME, socket.EAI_NODATA)
ROUTES, ROUTES_V6 = Path("/proc/net/route"), Path("/proc/net/ipv6_route")


def forms(address):
    """The address, and the IPv4 ones that an IPv6 address can hide."""
    found = [address]
    if address.version == 6:
        found += [address.ipv4_mapped, address.sixtofour, *(address.teredo or ())]
        if any(address in network for network in _V4_IN_V6):
            found.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
    return [item for item in found if item is not None]


def is_refused(text, own=()):
    """`own`: the networks of the containers. The other private networks are accepted."""
    return any(
        item.is_loopback
        or item.is_unspecified
        or item.is_link_local
        or item.is_multicast
        or item in _THIS_HOST
        or item in _LOCAL_TRANSLATION
        or any(item in network for network in own)
        for item in forms(ipaddress.ip_address(text))
    )


def direct_networks(routes, routes_v6=""):
    """The networks reached without a gateway, from /proc/net/route and /proc/net/ipv6_route."""
    found = []
    for line in routes.splitlines()[1:]:
        _, network, gateway, *_, mask, _, _, _ = line.split()
        if int(mask, 16) and not int(gateway, 16):
            values = (int(part, 16).to_bytes(4, "little") for part in (network, mask))
            address, netmask = map(ipaddress.IPv4Address, values)
            found.append(ipaddress.ip_network(f"{address}/{netmask}", strict=False))
    for line in routes_v6.splitlines():
        network, length, _, _, gateway, *_ = line.split()
        if int(length, 16) and not int(gateway, 16):
            address = ipaddress.IPv6Address(int(network, 16))
            found.append(ipaddress.ip_network(f"{address}/{int(length, 16)}", strict=False))
    return found


def own_networks():
    """Those of this container: the rest of the stack, and the machine that runs it."""
    v6 = ROUTES_V6.read_text() if ROUTES_V6.exists() else ""  # no IPv6 at all
    return direct_networks(ROUTES.read_text(), v6)


def machine():
    """The networks where Docker Desktop puts the machine, for its containers. [] without it.

    Raise OSError when the name server does not answer: it is then not known.
    """
    found = []
    for name in _MACHINE:
        try:
            found += resolve(name, 443)
        except socket.gaierror as error:
            if error.errno not in _NO_SUCH_NAME:  # no answer: nobody knows
                raise
    parsed = [ipaddress.ip_address(address.partition("%")[0]) for address in found]
    # The size that Docker Desktop gives to them.
    lengths = {4: 24, 6: 64}
    return [
        ipaddress.ip_network(f"{address}/{lengths[address.version]}", strict=False)
        for address in parsed
    ]


def resolve(host, port, flags=0):
    """The addresses of a name, in the order of the system. Raise OSError."""
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, flags=flags)
    return [address[0] for *_, address in found]


def written(host):
    """The address in the place of a name, in any form such as 127.1, without asking anybody."""
    try:
        return resolve(host, 443, socket.AI_NUMERICHOST)
    except (OSError, UnicodeError):  # UnicodeError: a name that cannot exist
        return []
