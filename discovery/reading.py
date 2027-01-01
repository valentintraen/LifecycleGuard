"""What the answers of a server say: pure functions. The text is untrusted.

Anything unexpected raises ValueError, which means "unknown".
"""

import posixpath
import re
from dataclasses import dataclass

MOST = 2000  # names of one kind on one server: more is not a usable answer

# Accepted characters. A name with any other one is counted, and never kept. None of them has a
# meaning in a shell, in a pattern of names of packages, or in a page.
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,99}", re.ASCII)
SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,99}", re.ASCII)
IMAGE = re.compile(r"[a-z0-9]+(?:[a-z0-9._:-]*[a-z0-9])?(?:/[a-z0-9]+(?:[a-z0-9._-]*[a-z0-9])?)*")
VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,99}", re.ASCII)
PORT = re.compile(r"(tcp|udp)/([1-9]\d{0,4})")

ACTIVE = {"active", "reloading", "refreshing", "activating"}
STATES = ACTIVE | {"inactive", "failed", "deactivating", "maintenance"}
FIELDS = {"Id", "ActiveState", "FragmentPath"}


def is_image(name):
    return len(name) <= 200 and bool(IMAGE.fullmatch(name))


def version(text):
    """ "" when it is not usable: a version is only displayed, and "" is displayed as unknown."""
    return text if VERSION.fullmatch(text) else ""


@dataclass(frozen=True)
class Unit:
    name: str  # without what follows the @: it can be the name of a customer or of a person
    path: str  # only used to find its package, never kept


def _unit(id_):
    """`postgresql@16-main.service` is `postgresql`. None if its characters are not accepted."""
    name = id_.removesuffix(".service").removesuffix(".socket").partition("@")[0]
    return name if SERVICE.fullmatch(name) else None


def services(text):
    """(active units, number of the names that are not usable)."""
    units, refused = set(), 0
    for block in filter(str.strip, text.split("\n\n")):
        values = {}
        for line in block.strip("\n").split("\n"):
            key, equals, value = line.partition("=")
            if not equals or key not in FIELDS or key in values:
                raise ValueError("unexpected property")
            values[key] = value
        id_, state = values.get("Id", ""), values.get("ActiveState")
        if values.keys() != FIELDS or state not in STATES or not id_.endswith(".service"):
            raise ValueError("unexpected service")
        if state in ACTIVE:
            if name := _unit(id_):
                units.add(Unit(name, values["FragmentPath"]))
            else:
                refused += 1
    if not units:
        raise ValueError("no active service at all")
    if len(units) > MOST:
        raise ValueError("too many services")
    return units, refused


def sockets(text):
    """({name of a service: its ports, such as "tcp/443"}, ports without a known program).

    "" is the name of what is not a service.
    """
    found, unclear, has_groups = {}, set(), False
    for line in filter(str.strip, text.splitlines()):
        fields = line.split()
        has_groups = has_groups or any(item.startswith("cgroup:") for item in fields[6:])
        if len(fields) < 6 or fields[0] not in ("tcp", "udp"):
            raise ValueError("unexpected socket")
        port = f"{fields[0]}/{fields[4].rpartition(':')[2]}"
        if not is_port(port):
            raise ValueError("unexpected port")
        group = next((item[7:] for item in fields[6:] if item.startswith("cgroup:")), "")
        if group.startswith("/") and group != "/":  # the root says nothing, as before cgroup v2
            found.setdefault(_service_of(group), set()).add(port)
        else:  # not given, "/" or "unreachable:…"
            unclear.add(port)
    if not found and not unclear:  # this session comes through a port
        raise ValueError("no open port at all")
    if not has_groups:
        raise ValueError("this version of ss does not name the services")
    if sum(map(len, found.values())) + len(unclear) > MOST:
        raise ValueError("too many ports")
    return found, unclear


def is_port(text):
    match = PORT.fullmatch(text)
    return bool(match) and int(match[2]) < 65536


def _service_of(group):
    """In any slice, except `/user.slice`: it has the programs of a person."""
    parts = group.split("/")
    if len(parts) < 3 or parts[1] == "user.slice" or not parts[1].endswith(".slice"):
        return ""
    # What follows a scope is in a container, or in the session of a person: not a service of here.
    parts = parts[: next((i for i, part in enumerate(parts) if part.endswith(".scope")), None)]
    # systemd itself can listen for a service, and starts it at the first connection.
    units = [part for part in parts[2:] if part.endswith((".service", ".socket"))]
    return (_unit(units[0]) or "") if units else ""


def _same(path):
    """`/lib` and `/usr/lib` are the same folder, but a package can name either of them."""
    return path.removeprefix("/usr")


def _complete(text):
    """The lines, without the last one, that proves that the answer is whole."""
    lines = text.splitlines()
    statuses = lines.pop().removeprefix("status=").split() if lines else []
    if len(statuses) != 2 or not set(statuses) <= {"0", "1"}:
        raise ValueError("the search did not end normally")
    return lines


def dpkg_owners(text):
    """{path of a file: package}. The status 1 means that nothing matches one of the names."""
    owners = {}
    for line in _complete(text):
        names, colon, path = line.partition(": ")
        if line.startswith(("diversion by ", "local diversion ")):
            continue
        if not colon or not path.startswith("/"):
            raise ValueError("unexpected owner")
        # `name:amd64, other: /path`: the first one is enough, they are of the same software.
        name = names.split(", ")[0].partition(":")[0]
        owners[_same(path)] = name if PACKAGE.fullmatch(name) else None
    return owners


def rpm_owners(text):
    lines = _complete(text)
    if not text.rstrip().endswith("status=0 0"):
        raise ValueError("the search did not end normally")
    owners = {}
    for line in lines:
        name, tab, path = line.partition("\t")
        if not tab or not path.startswith("/"):
            raise ValueError("unexpected owner")
        owners[_same(path)] = name if PACKAGE.fullmatch(name) else None
    return owners


OWNERS = {"dpkg": dpkg_owners, "rpm": rpm_owners}


def owner_of(unit, owners):
    """The package of a service, "" when no package has its file, None when its name is refused."""
    if _same(unit.path) in owners:
        return owners[_same(unit.path)]
    # Copied there to be changed, as `systemctl edit --full` does: the package has the original.
    name = posixpath.basename(unit.path)
    if posixpath.dirname(unit.path) == "/etc/systemd/system":
        return owners.get(f"/lib/systemd/system/{name}", "")
    # Written by systemd for a former script of start: its file is in no package.
    name = name.removesuffix(".service")
    if "/generator" in unit.path and name:
        paths = f"/etc/init.d/{name}", f"/etc/rc.d/init.d/{name}"
        return next((owners[path] for path in paths if path in owners), "")
    return ""
