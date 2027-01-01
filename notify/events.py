"""What a notification can tell: rules that are pure functions, on what `watch` reads."""

from dataclasses import dataclass, field, replace

from .rules import fill, plain

CVE, EOL, LATE, WAITING, DATA = "cve", "eol", "late", "waiting", "data"
BACKUP = "backup"
WITHOUT_SERVER = (DATA, BACKUP)
INSTALLED, REMOVED, UPDATED = "installed", "removed", "updated"
CHANGES = (INSTALLED, REMOVED, UPDATED)

ALL, BY_SOFTWARE, BY_CVE = "all", "software", "cve"
GROUPINGS = {
    ALL: "One message for everything that is new",
    BY_SOFTWARE: "One message for each software",
    BY_CVE: "One message for each CVE",
}


@dataclass(frozen=True)
class Template:
    """A message that is ready to be used, as many times as needed."""

    label: str
    help: str
    one: str
    many: str
    path: str  # page that has the details
    own_path: str = ""  # the same one, for a single software
    groupings: tuple = (ALL,)


SOFTWARE = (ALL, BY_SOFTWARE)
PLACES = "/dashboards/places/?component="
TEMPLATES = {
    INSTALLED: Template(
        "Software installed",
        "A software that a collection finds for the first time on a server.",
        *("installation", "installations"),
        *("/changes/?days=30", PLACES, SOFTWARE),
    ),
    REMOVED: Template(
        "Software removed",
        "A software that a successful collection no longer finds. A failure never says it.",
        *("removal", "removals"),
        *("/changes/?days=30", f"{PLACES[:-10]}status=removed&component=", SOFTWARE),
    ),
    UPDATED: Template(
        "Software updated",
        "Another version, in the place of the former one.",
        *("update", "updates"),
        *("/changes/?days=30", PLACES, SOFTWARE),
    ),
    CVE: Template(
        "New CVEs",
        "A CVE found on a server, or whose priority becomes higher.",
        *("new CVE", "new CVEs"),
        *("/cves/", "/cves/?component=", (ALL, BY_SOFTWARE, BY_CVE)),
    ),
    EOL: Template(
        "End of life",
        "A version at its end of life, or close to it.",
        *("end of life", "ends of life"),
        *("/dashboards/eol/", "/dashboards/eol/?component=", SOFTWARE),
    ),
    LATE: Template(
        "Servers not collected",
        "Servers not collected for more than 3 days.",
        *("server not collected", "servers not collected", "/servers/?seen=late"),
    ),
    WAITING: Template(
        "Decisions to make",
        "What waits for a person: a host key, or the products of a software.",
        *("decision to make", "decisions to make", "/"),
    ),
    DATA: Template(
        "Data that is not up to date",
        "Public data that is too old: without it, no news would look like good news.",
        *("source not up to date", "sources not up to date", "/"),
    ),
    BACKUP: Template(
        "Backups",
        "A backup that failed, or the last one is too old. Told once until the next success.",
        *("problem with the backups", "problems with the backups", "/system/backups/"),
    ),
}
# Highest number of a priority that is told. 0: only those known to be exploited, and P1.
THRESHOLDS = {
    1: "P1, and those known to be exploited",
    2: "P1 and P2, and those known to be exploited",
    3: "P1 to P3, and those known to be exploited",
    4: "Every CVE, with those that are not scored",
}
MAX_LINES = 30
MAX_SERVERS = 5
MAX_LINE = 400
MAX_TITLE = 200
# Messages of one notification at the same time. What is left is in a last one.
MAX_GROUPS = 20


@dataclass(frozen=True)
class Item:
    key: str
    text: str
    servers: frozenset | None = None  # None: it concerns no server
    # A higher one is told again: a CVE that becomes urgent after it was told.
    level: int = 0
    order: tuple = ()
    component: int | None = None
    subject: str = ""  # name of the software
    cve: str = ""
    date: object = None  # of a change
    days: int | None = None  # before the end of life
    priority: int | None = None  # of a CVE
    is_exploited: bool = False
    apart: frozenset = frozenset()  # CVEs counted apart: one line for all, whatever the threshold
    # What differs between the servers: ((servers, version, result), …)
    places: tuple = ()

    def text_for(self, servers):
        """Only the versions of the servers that are named."""
        own = [place for place in self.places if place[0] & servers]
        found = [", ".join(sorted({place[part] for place in own})) for part in (1, 2)]
        return f"{self.text} {found[0]}, {found[1]}" if own else self.text


@dataclass
class Selection:
    """What is new for a notification."""

    lines: list = field(default_factory=list)  # [(Item, servers to name)]
    known: dict = field(default_factory=dict)  # {key: (servers, level)} to save


def is_told(item, threshold, ignored=(), days=None):
    """Without a score, a CVE is only told with every other one."""
    if item.component is not None and item.component in ignored:
        return False
    if days is not None and item.days is not None and item.days > days:
        return False
    is_high = item.priority is not None and item.priority <= threshold
    return item.is_exploited or bool(item.apart) or is_high or threshold == max(THRESHOLDS)


def select(items, known, allowed=None):
    """Compare with what was already told. `allowed`: servers of the tags, or None for all.

    A server that gets later something already told for another one is new.
    """
    found = Selection()
    for item in items:
        servers = item.servers
        if servers is not None and allowed is not None:
            servers = servers & allowed
        if servers is not None and not servers:
            continue
        servers = servers or frozenset()
        before, level = known.get(item.key, (None, 0))
        if before is None:
            found.lines.append((item, servers))
        elif item.level > level:
            found.lines.append((item, servers))
        elif servers - before:
            found.lines.append((item, servers - before))
        else:
            continue
        found.known[item.key] = servers | (before or frozenset()), max(item.level, level)
    found.lines.sort(key=lambda line: line[0].order)
    return found


def _named(servers, names):
    known = sorted(names[key] for key in servers if key in names)
    text = ", ".join(plain(name) for name in known[:MAX_SERVERS])
    left = len(known) - MAX_SERVERS
    return f"{text} and {left} other{'s' if left > 1 else ''}" if left > 0 else text


# Messages

VARIABLES = ["subject", "what", "servers", "list", "count"]


@dataclass(frozen=True)
class Message:
    title: str
    text: str
    count: int
    path: str


def ready_title(grouping):
    """The one that is used when a person writes none."""
    if grouping == BY_CVE:
        return "LifecycleGuard: {{ subject }} on {{ servers }}"
    if grouping == BY_SOFTWARE:
        return "LifecycleGuard: {{ subject }}, {{ what }} on {{ servers }}"
    return "LifecycleGuard: {{ what }}"


READY_TEXT = "{{ list }}"


def _cves(number):
    return f"{number} CVE{'s' if number > 1 else ''}"


def apart_line(number):
    return f"{_cves(number)} counted apart, kernel without a known package"


def apart_note(number):
    """At the end of each message about CVEs, when some of them are not told one by one."""
    if not number:
        return ""
    return f"Counted apart, not told one by one: {_cves(number)}, kernel without a known package."


def messages(event, grouping, lines, names, title="", text="", tag=None, note=""):
    """The messages for all that is new. `names`: {server key: name}. `tag`: key of the only one.

    `note`: last line of each list.
    """
    if grouping == ALL:
        return [_message(event, ALL, lines, names, title, text, tag, note)]
    groups = {}
    for item, servers in lines:
        key = item.cve if grouping == BY_CVE else item.component
        groups.setdefault(key, []).append((item, servers))
    # What has no software, such as a first collection, is together.
    others = groups.pop(None, []) + groups.pop("", [])
    kept = list(groups.values())
    if len(kept) > MAX_GROUPS:
        others = [line for group in kept[MAX_GROUPS - 1 :] for line in group] + others
        kept = kept[: MAX_GROUPS - 1]
    style = title, text, tag, note
    found = [_message(event, grouping, group, names, *style) for group in kept]
    if others:  # the title of a person speaks of one software
        others.sort(key=lambda line: line[0].order)
        found.append(_message(event, ALL, others, names, "", "", tag, note))
    return found


def _message(event, grouping, lines, names, title, text, tag, note):
    template = TEMPLATES[event]
    has_each = event in (LATE, WAITING)  # each server is something to do
    places, apart = {}, set()
    for item, servers in lines:  # the same thing on several servers is one line
        own = item.text_for(servers)
        places[own] = places.get(own, frozenset()) | servers
        apart |= {own} if item.apart else set()
    rows = list(places.items())
    sizes = [
        0 if own in apart else max(1, len(servers)) if has_each else 1 for own, servers in rows
    ]
    number, all_servers = sum(sizes), frozenset().union(*places.values())
    shown = []
    for own, servers in rows[:MAX_LINES]:
        where = f" ({_named(servers, names)})" if servers else ""
        shown.append(f"- {plain(own)[:MAX_LINE]}{where}")
    if left := sum(sizes[MAX_LINES:]):
        shown.append(f"… and {left} other{'s' if left > 1 else ''}: see the application.")
    # Never cut without saying it: they are not told again.
    if cut := [servers for own, servers in rows[MAX_LINES:] if own in apart]:
        what, there = f"line{'s' if len(cut) > 1 else ''}", len(frozenset().union(*cut))
        shown.append(
            f"… and {len(cut)} other {what} of CVEs counted apart, on {there} "
            f"server{'s' if there != 1 else ''}: see the application."
        )
    if note and not apart & {own for own, _ in rows[:MAX_LINES]}:  # its line has the number
        shown.append(note)
    what = f"{number} {template.many if number > 1 else template.one}"
    if not number:  # never "0 new CVEs": these ones are new for the person who reads
        number = len(frozenset().union(*(item.apart for item, _ in lines)))
        what = f"{_cves(number)} counted apart"
    first, path = lines[0][0], template.path
    subject = {BY_SOFTWARE: first.subject, BY_CVE: first.cve}.get(grouping, "")
    if grouping == BY_CVE:
        path = f"/cves/{first.cve}/"
    elif grouping == BY_SOFTWARE:
        path = f"{template.own_path}{first.component}"
    if tag and template.own_path and grouping != BY_CVE:
        path += f"{'&' if '?' in path else '?'}tag={tag}"
    values = {
        "subject": plain(subject),
        "what": what,
        "servers": f"{len(all_servers)} server{'s' if len(all_servers) != 1 else ''}",
        "list": "\n".join(shown),
        "count": number,
    }
    title = fill(title or ready_title(grouping), values)
    title = " ".join(title.split())[:MAX_TITLE]
    return Message(title, fill(text or READY_TEXT, values), number, path)


# Example: fictional things, for the preview and the test of a notification


def example(event, grouping, title="", text=""):
    names = {1: "web-1.example.com", 2: "web-2.example.com"}
    both, one = frozenset(names), frozenset([1])
    base = Item("a", "", both, component=0, subject="Example")
    texts = {
        INSTALLED: ("Example installed: 2.4.1",),
        REMOVED: ("Example removed: 2.4.1",),
        UPDATED: ("Example updated: 2.4.1 → 2.4.2",),
        CVE: ("CVE-2026-0001 P1 urgent, known to be exploited: Example 2.4.1, affected",),
        EOL: ("Example 2.4.1, end of life on 2026-12-31",),
        LATE: ("Not collected since 2026-12-01",),
        WAITING: ("Example: choose the product of its CVEs",),
        DATA: ("NVD: last data of 2026-12-01",),
        BACKUP: ("Backup failed on 2026-12-01: The disk of the backups is full.",),
    }
    if event == CVE and grouping != BY_CVE:
        texts[CVE] += ("CVE-2026-0002 P1 urgent: Example 2.4.1, affected",)
    servers = [frozenset() if event in (WAITING, *WITHOUT_SERVER) else both, one]
    lines = [
        (replace(base, key=line, text=line, cve="CVE-2026-0001"), own)
        for line, own in zip(texts[event], servers, strict=False)
    ]
    message = messages(event, grouping, lines, names, title, text)[0]
    return replace(message, path=TEMPLATES[event].path)  # nothing fictional has a page
