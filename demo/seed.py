"""Fill an EMPTY database with a fictional installation: see demo/README.md.

    python -m demo.seed check       refuse a database that already has something
    python -m demo.seed import      ask the worker for the public data
    python -m demo.seed has-data    is it there? 3: not yet
    python -m demo.seed create      accounts, servers and software
    python -m demo.seed is-ready    has the worker compared everything? 3: not yet
    python -m demo.seed finish      decisions, messages, backups and warnings

The choices only depend on SEED: two installations with the same public data are the same.
No server is contacted: there is no SSH profile, and the worker has no way out.
"""

import base64
import os
import sys
from datetime import datetime, time, timedelta
from pathlib import Path
from random import Random

import django

SEED = 2026
DOMAIN = "example.com"


class NotEmpty(Exception):
    pass


def fictional_key(random):
    """A host key of nobody: the right shape, made of random bytes."""
    kind = b"ssh-ed25519"
    parts = [kind, random.randbytes(32)]
    blob = b"".join(len(part).to_bytes(4, "big") + part for part in parts)
    return f"ssh-ed25519 {base64.b64encode(blob).decode()}"


def names(roles, sites):
    """[(name, role)], such as web-paris-01.example.com."""
    found = []
    for role, number, _ in roles:
        for place in range(number):
            site = sites[place % len(sites)]
            found.append((f"{role}-{site}-{place // len(sites) + 1:02}.{DOMAIN}", role))
    return found


def check():
    """Raise NotEmpty if a person or a collection wrote something in this database."""
    from django.contrib.auth import get_user_model

    from audit.models import AuditEntry
    from catalog import loader
    from catalog.models import Component
    from collect.models import Installation
    from inventory.models import Server, SSHProfile, Tag
    from jobs.models import Job
    from notify.models import Contact
    from vulns.models import CheckedPackage

    models = [get_user_model(), Server, SSHProfile, Tag, Installation, Contact]
    models += [CheckedPackage]
    found = [model._meta.verbose_name_plural for model in models if model.objects.exists()]
    if AuditEntry.objects.exclude(author_name="").exists():
        found.append("audit entries of a person")
    if Job.objects.exclude(server=None).exists():
        found.append("collections")
    folder = Path(loader.__file__).parent
    files = ["starter.toml", "products.toml"]
    known = set().union(*(loader.parse((folder / name).read_text()) for name in files))
    if set(Component.objects.values_list("name", flat=True)) - known:
        found.append("components that are not in the catalog of the repository")
    if found:
        raise NotEmpty(f"This database is not empty: {', '.join(map(str, found))}.")


# Public data


def request_import():
    """The same downloads as in a real installation. The worker makes them."""
    from jobs.models import Job
    from jobs.services import enqueue_alone
    from nvd.services import request_full

    check()
    for type_ in (Job.Type.EOL_IMPORT, Job.Type.CVE_IMPORT, Job.Type.EPSS_IMPORT):
        enqueue_alone(None, type_)
    request_full(None)


def has_data():
    from jobs.models import Job
    from lifecycle.models import Import
    from nvd.models import State
    from nvd.services import missing_years
    from scores.models import EpssFile
    from vulns.models import Source

    if failed := Job.objects.filter(server=None, status="failed").first():
        raise RuntimeError(f"{failed.get_type_display()}: {failed.message}")
    found = Import.objects.exists() and EpssFile.objects.exclude(imported_at=None).exists()
    found = found and Source.objects.exists() and not Source.objects.filter(imported_at=None)
    covered = State.objects.exclude(covered_until=None).exists()
    waits = Job.objects.filter(status__in=("queued", "running")).exists()
    return bool(found and covered and not missing_years() and not waits)


# Creation


def create():
    from django.db import transaction

    with transaction.atomic():
        check()
        _Creation().run()


class _Creation:
    def __init__(self):
        from django.utils import timezone

        from catalog.models import Component

        self.random, self.now = Random(SEED), timezone.now()  # noqa: S311
        # The catalog was loaded now: else each collection would look older than what it asked.
        Component.objects.update(detection_changed_at=self.ago(days=365))
        self.components = {row.name: row for row in Component.objects.all()}

    def ago(self, **fields):
        return self.now - timedelta(**fields)

    def run(self):
        self.admin = self.accounts()
        self.servers = self.fleet()
        self.tags()
        self.software()
        self.collections()
        self.decommission()
        self.compare()
        self.pins()
        self.suggestions()

    def accounts(self):
        from django.contrib.auth import get_user_model

        from accounts.roles import Role
        from accounts.services import create_user

        user, password = get_user_model(), os.environ["DEMO_PASSWORD"]
        admin = user.objects.create_superuser("admin", password=password)
        roles = {"morgan": Role.MANAGER, "alex": Role.VIEWER, "sam": Role.VIEWER}
        roles |= {"jo": Role.MANAGER, "kim": Role.VIEWER}  # these two have no tag
        for name, role in roles.items():
            create_user(admin, user(username=name, role=role), password)
            user.objects.filter(username=name).update(must_change_password=False)
        return admin

    def fleet(self):
        from inventory.models import Server

        from .data import ROLES, SITES, SYSTEMS

        # The old systems are fewer than the recent ones.
        releases = self.random.choices(list(SYSTEMS), [3, 16, 13, 6, 4, 3, 8], k=60)
        rows = []
        for place, (name, role) in enumerate(names(ROLES, SITES)):
            release = releases.pop()
            if role in ("cache", "mail", "net"):  # their software is only listed for Debian
                release = ["debian:bookworm", "debian:trixie"][place % 2]
            server = Server(name=name, address=f"192.0.2.{place + 10}", release=release)
            server.os = SYSTEMS[release][1]
            server.host_key = fictional_key(self.random)
            server.connection_status, server.tested_at = "ok", self.ago(hours=2)
            server.role = role
            rows.append(server)
        for server in Server.objects.bulk_create(rows):
            # An address of the documentation has no owner; the port is the usual one.
            server.last_contact = self.ago(hours=2)
        return rows

    def tags(self):
        from inventory.forms import TagForm
        from inventory.models import ServerTag, Tag
        from inventory.services import save_tag

        rules = [
            ("Production", "rose", r"-0[12]\."),
            ("Staging", "ochre", r"-0[3-9]\."),
            ("Web", "blue", r"^(web|app|proxy)-"),
            ("Databases", "violet", r"^(db|cache)-"),
            ("Tools", "olive", r"^(ci|mon|tool)-"),
            ("Paris", "teal", r"-paris-"),
            ("Lyon", "cyan", r"-lyon-"),
            ("Madrid", "copper", r"-madrid-"),
            ("Exposed to the Internet", "plum", ""),
        ]
        for name, color, expression in rules:
            form = TagForm({"name": name, "color": color, "expression": expression})
            if not form.is_valid():
                raise ValueError(form.errors.as_text())
            save_tag(self.admin, form)
        exposed = Tag.objects.get(name="Exposed to the Internet")
        for server in self.servers:  # given by a person, beside those of the rules
            if server.role in ("web", "proxy", "mail") and self.random.random() < 0.6:
                ServerTag.objects.create(server=server, tag=exposed)
        seen = {"morgan": ["Production"], "alex": ["Paris"], "sam": ["Databases", "Tools"]}
        for name, own in seen.items():
            user = type(self.admin).objects.get(username=name)
            user.tags.set(Tag.objects.filter(name__in=own))

    # Software

    def software(self):
        from collect.models import Installation

        from .data import EVERY, KERNELS, OTHERS, PACKAGES, RECENT, ROLES, SYSTEMS

        wanted, self.rows = {role: own for role, _, own in ROLES}, []
        used = set()
        for server in self.servers:
            component, _, version = SYSTEMS[server.release]
            command = f'. /etc/os-release && if [ "$ID" = {component.split("_")[0]} ]'
            self.add(server, component, "command", command, version)
            self.kernel(server, *self.random.choice(KERNELS[server.release]))
            own = [name for name in EVERY if server.release in PACKAGES[name]]
            for name in wanted[server.role]:
                name, is_certain = name.removeprefix("certain:"), name.startswith("certain:")
                available = name in OTHERS or server.release in PACKAGES[name]
                # Each one is somewhere, whatever the draw.
                if available and (is_certain or name not in used or self.random.random() < 0.45):
                    own.append(name)
                    used.add(name)
            for name in own:
                if name in OTHERS:
                    origin, target, versions = OTHERS[name]
                    self.versions(server, name, origin, target, versions)
                else:
                    self.packages(server, name, PACKAGES[name][server.release])
        self.removed()
        for row in self.rows:
            hours = RECENT.get((row.component.name, row.version))
            if hours and row.ended_at is None:
                row.first_seen = self.ago(hours=hours)
        Installation.objects.bulk_create(self.rows)

    def add(self, server, component, origin, name, version, **fields):
        from collect.models import Installation

        first_seen = self.ago(days=self.random.randint(45, 190), hours=self.random.randint(0, 23))
        values = {"full_version": version, "first_seen": first_seen}
        values |= {"last_seen": self.ago(hours=2)} | fields
        row = Installation(
            server=server,
            component=self.components[component],
            origin=origin,
            name=name,
            version=version,
            **values,
        )
        self.rows.append(row)
        return row

    def kernel(self, server, version, source):
        """Linked to its package, or only what `uname` says: see catalog/kernel.py."""
        fields = {}
        if source:
            fields = {"source_package": source, "source_version": version, **origin(server.release)}
            fields["full_version"] = version
        shown = version.partition(".el")[0] if server.release.startswith("rocky") else version
        self.add(server, "linux_kernel", "command", "uname -v; uname -r", shown, **fields)

    def packages(self, server, component, versions):
        last = self.random.choice(versions)
        former = versions[: versions.index(last)]
        name, version, fields = package(server.release, last)
        row = self.add(server, component, "package", name, version, **fields)
        if former and self.random.random() < 0.5:
            self.updated(row, package(server.release, former[-1]))

    def versions(self, server, component, origin, name, versions):
        number = self.random.randrange(len(versions))
        fields = {}
        if origin == "package":
            fields = {"provider": "other", "source_package": name}
        elif origin == "docker":
            fields = {"full_version": versions[number]}
            name = f"{name}:{versions[number]}"
        row = self.add(server, component, origin, name, versions[number], **fields)
        if number and self.random.random() < 0.5:
            before = versions[number - 1]
            self.updated(row, (row.name.replace(row.version, before), before, {}))

    def updated(self, row, former):
        """The version that `row` replaced, some day of the last weeks."""
        name, version, fields = former
        when = self.ago(days=self.random.choice([0, 1, 2, 4, 6, 9, 13, 18, 24]), hours=5)
        same = {key: getattr(row, key) for key in ("provider", "repository", "source_package")}
        old = self.add(row.server, row.component.name, row.origin, name, version, **(same | fields))
        old.ended_at = row.first_seen = when
        old.last_seen = when - timedelta(days=1)

    def removed(self):
        """Uninstalled, without anything in its place: only the history of the server has it."""
        first = {}
        for server in self.servers:
            first.setdefault(server.role, server)
        for role, component, origin_, name, version, age in [
            ("web", "memcached", "package", "memcached", "1.6.18", timedelta(days=6)),
            ("db", "nginx", "package", "nginx", "1.22.1", timedelta(days=12)),
            ("app", "rabbitmq", "docker", "rabbitmq:3.12.10", "3.12.10", timedelta(hours=8)),
            ("ci", "nodejs", "package", "nodejs", "18.20.4", timedelta(days=20)),
        ]:
            server = first[role]
            self.rows = [
                row
                for row in self.rows
                if row.server is not server or row.component.name != component
            ]
            row = self.add(server, component, origin_, name, version)
            row.ended_at = self.now - age
            row.last_seen = row.ended_at - timedelta(days=1)

    def compare(self):
        """What the worker does after the import of the dates, and after each collection."""
        from collect.models import Installation
        from lifecycle.automatic import update
        from vulns.services import check as check_packages

        update()
        by_release = {}
        for row in Installation.objects.select_related("server"):
            by_release.setdefault(row.server.release, []).append(row)
        for release, rows in by_release.items():
            check_packages(release, rows)

    # Collections

    def collections(self):
        from inventory.models import Server
        from jobs.models import Job

        problems = {  # {place of the server: (status of the connection, days without a collection)}
            4: ("unreachable", 9),
            13: ("timeout", 5),
            21: ("host_key_changed", 6),
            30: ("auth_failed", 12),
            37: ("unknown_name", 21),
            44: ("host_key_new", None),  # never collected
            48: ("unreachable", None),
        }
        jobs = []
        for place, server in enumerate(self.servers):
            status, days = problems.get(place, ("ok", 0))
            if days is None:
                self.forget(server)
            else:
                if days:
                    self.rows_of(server).update(last_seen=self.ago(days=days))
                    server.last_contact = self.ago(days=days)
                for day in range(days, days + 7):
                    jobs.append(self.collection(server, day))
            if status != "ok":
                server.connection_status = status
                for day in range(min(days or 3, 3)):
                    jobs.append(self.collection(server, day, status))
            if status.startswith("host_key"):
                server.pending_host_key = fictional_key(self.random)
        self.servers[34].is_suspended = True
        self.servers[34].notes = "Being moved to another datacenter."
        jobs.sort(key=lambda job: job.started_at)
        self.last = {job.server_id: job.finished_at for job in jobs if job.status == "done"}
        for job in Job.objects.bulk_create(jobs):
            Job.objects.filter(pk=job.pk).update(created_at=job.started_at)
        fields = ["last_contact", "connection_status", "pending_host_key", "host_key"]
        fields += ["is_suspended", "notes", "os", "release"]
        Server.objects.bulk_update(self.servers, fields)

    def read_at(self, server, days=0):
        """Nothing is more recent than the last collection that succeeded."""
        return self.last[server.pk] - timedelta(days=days)

    def rows_of(self, server):
        from collect.models import Installation

        return Installation.objects.filter(server=server, ended_at=None)

    def forget(self, server):
        """Nothing was ever read on it."""
        from collect.models import Installation

        Installation.objects.filter(server=server).delete()
        server.last_contact, server.host_key, server.os, server.release = None, "", "", ""

    def collection(self, server, day, failure=None):
        from inventory.models import CONNECTION_HELP, ConnectionStatus
        from jobs.models import Job

        started = self.ago(days=day, hours=2, seconds=self.random.randint(0, 900))
        job = Job(type="collect", server=server, status="done", started_at=started)
        job.finished_at = started + timedelta(seconds=self.random.randint(3, 25))
        if failure:
            status = ConnectionStatus(failure)
            job.status, job.message = "failed", f"{status.label}. {CONNECTION_HELP[status]}"
        else:
            job.unknown = self.unknown(server)
        return job

    def unknown(self, server):
        """What the collections of this server cannot tell, always the same."""
        random, found = Random(server.name), []  # noqa: S311
        installed = {row.component.name for row in self.rows if row.server is server}
        # Sentences of catalog/commands.py: they are translated.
        stopped = "Connection refused: the service may be stopped."
        denied = "Docker is installed, but its containers could not be listed."
        if server.role in ("app", "tool") and random.random() < 0.5:
            for name in sorted({"jenkins", "sonarqube", "golang"} - installed):
                found.append(
                    (
                        name,
                        "No version was found in the output." if name == "golang" else stopped,
                        True,
                    )
                )
        if server.role == "ci":
            found += [(name, denied, False) for name in sorted({"docker"} - installed)]
        if server.role == "mon" and random.random() < 0.6 and "elasticsearch" not in installed:
            found.append(("elasticsearch", stopped, False))
        return [
            {"key": self.components[name].pk, "component": name, "reason": reason}
            | ({"aside": True} if is_aside else {})
            for name, reason, is_aside in found
        ]

    def decommission(self):
        from inventory.services import decommission

        decommission(self.admin, self.servers[-1].pk)

    def pins(self):
        from collect.models import Pin, PinReading

        for server in self.servers:
            if not server.release.startswith(("debian", "ubuntu")):
                continue
            date = self.read_at(server)
            PinReading.objects.create(server=server, state="read", checked_at=date, read_at=date)
            if server.role in ("db", "ci") and self.random.random() < 0.6:
                package = "postgresql-15" if server.role == "db" else "docker-ce"
                pin = "version 15.7*" if server.role == "db" else "version 5:24.*"
                place = f"/etc/apt/preferences.d/{package}"
                Pin.objects.create(
                    server=server, package=package, pin=pin, priority=1001, file=place
                )

    def suggestions(self):
        from discovery.models import Sighting, Source, SourceReading, Suggestion

        seen = [
            ("package", "chrony", "4.3", ["chrony.service"], ["udp/323"], ["web", "db"]),
            ("package", "fail2ban", "1.0.2", ["fail2ban.service"], [], ["web", "mail"]),
            ("image", "minio/minio", "RELEASE.2024-01-31", [], ["tcp/9000"], ["app"]),
            ("service", "backup-agent", "", ["backup-agent.service"], None, ["db"]),
        ]
        for kind, name, version, services, ports, roles in seen:
            suggestion = Suggestion.objects.create(kind=kind, name=name)
            for server in self.servers:
                if server.role in roles and server.last_contact:
                    values = {"services": services, "ports": ports}
                    values["seen_at"] = self.read_at(server, days=1)
                    suggestion.sightings.create(server=server, version=version, **values)
        assert Sighting.objects.exists()  # noqa: S101
        for server in self.servers:
            if server.last_contact:
                for source in Source.values:
                    dates = dict.fromkeys(("checked_at", "read_at"), self.read_at(server, days=1))
                    SourceReading.objects.create(server=server, source=source, **dates)


def origin(release):
    """Fields of what certainly comes from the distribution: see catalog/origins.py."""
    from vulns.rules import RPM_VENDORS

    system = release.partition(":")[0]
    if system == "rocky":
        return {"provider": "", "repository": RPM_VENDORS[system]}
    return {"provider": "distribution", "repository": system.capitalize()}


def package(release, row):
    """(name, version, other fields) of a package of the distribution."""
    from catalog.packages import debian_upstream_version

    name, full, source = row
    if release.startswith("rocky"):
        version = full.partition(":")[2] or full
        version = version.rpartition("-")[0]
    else:
        version = debian_upstream_version(full)
    # "keepalived 1:2.2.7-1": built again by Debian, from a source that has its own version.
    source, _, source_version = source.partition(" ")
    fields = {"full_version": full, "source_package": source or name, **origin(release)}
    if not release.startswith("rocky"):
        fields["source_version"] = source_version or full
    return name, version, fields


# Once the CVEs are known


def is_ready():
    """Nothing waits any more in the worker."""
    from django.db.models import Q

    from jobs.models import Job
    from matching import automatic, compare
    from matching.models import CheckedVersion

    waits = Job.objects.filter(Q(status="queued") | Q(status="running")).exists()
    waits = waits or automatic.is_needed() or any(True for _ in compare._pending())
    return not waits and CheckedVersion.objects.exists()


def finish():
    from django.contrib.auth import get_user_model
    from django.db import transaction
    from django.utils import timezone

    admin, now = get_user_model().objects.get(username="admin"), timezone.now()
    with transaction.atomic():
        _dates()
        _decisions(admin, now)
        _marks(admin)
        _messages(now)
        _backups(now)
        _tokens(now)
        _old_data(now)


def _dates():
    """Each CVE was found when its version was installed, or when it was published."""
    from collect.models import Installation
    from matching.models import Result
    from nvd.models import Vulnerability
    from vulns.models import Finding

    first, packages = {}, {}
    rows = Installation.objects.filter(ended_at=None)
    for row in rows.order_by("-first_seen"):  # the oldest one is kept
        first[row.component_id, row.version] = row.first_seen
        packages[row.source_package, row.source_version or row.full_version] = row.first_seen
    for model, path in ((Result, "checked"), (Finding, "package")):
        rows = list(model.objects.select_related(path))
        cves = {row.cve for row in rows}
        published = dict(
            Vulnerability.objects.filter(cve__in=cves).values_list("cve", "published_at")
        )
        for row in rows:
            own = getattr(row, path)
            if model is Result:
                since = first.get((own.component_id, own.version))
            else:
                since = packages.get((own.source or own.package, own.version))
                since = since or packages.get((own.package, own.version))
            dates = [date for date in (since, published.get(row.cve)) if date]
            row.opened_at = min(max(dates), row.opened_at) if dates else row.opened_at
        model.objects.bulk_update(rows, ["opened_at"], batch_size=2000)


def _decisions(admin, now):
    """What an admin entered or confirmed. The rest waits for a decision."""
    from datetime import date

    from catalog.models import Component
    from lifecycle.services import enter_date
    from matching.choices import decide

    from .data import CONFIRMED

    for component in Component.objects.filter(name__in=CONFIRMED):
        chosen = component.nvd_decision.choices.values_list("vendor", "product")
        decide(admin, component.pk, set(chosen))

    component = Component.objects.get(name="keepalived")
    enter_date(
        admin,
        component,
        "2.2",
        eol_date=date(now.year + 1, 6, 30),
        origin="Internal decision, reviewed each year",
    )


def _marks(admin):
    """CVEs that a person read, and judged without effect here."""
    from collect.models import Installation
    from dashboards.fleet import Fleet
    from exemptions.services import mark, select

    reasons = [
        "The module concerned is not enabled on these servers.",
        "Only reachable from the local network, where every account is trusted.",
        "Needs a local account: only the administrators have one.",
    ]
    fleet, done = Fleet(), set()

    def order(entry):
        return fleet.components[entry.row.component_id].name, entry.row.version, entry.release

    for entry in sorted(fleet.checked, key=order):
        # Neither urgent nor exploited, and one software for each reason.
        cves = [cve for cve, item in entry.found.items() if item.priority.level in (2, 3)]
        if not cves or entry.row.component_id in done or len(done) == len(reasons):
            continue
        found = Installation.objects.filter(server__in=entry.servers, ended_at=None)
        row = found.filter(
            component=entry.row.component_id,
            origin=entry.row.origin,
            full_version=entry.row.full_version,
        ).order_by("pk")[0]
        cves = sorted(cves)[:1]
        selection, is_saved = mark(admin, row, cves, reasons[len(done)], select(row, cves).seen)
        if not is_saved:
            raise RuntimeError(f"Not marked as not concerned: {selection.refusal}")
        done.add(entry.row.component_id)
    if len(done) < len(reasons):
        raise RuntimeError(f"Only {len(done)} CVEs could be marked as not concerned.")


def _messages(now):
    from config.crypto import encrypt
    from inventory.models import Tag
    from notify import events, watch
    from notify.models import Contact, Delivery, LinkAddress, Notification

    # What an admin enters when the site has another port than 443.
    LinkAddress.objects.create(address=f"https://localhost:{os.environ.get('DEMO_PORT', '8443')}")
    contacts = {}
    for name, host in (("Operations chat", "chat"), ("Ticketing", "tickets")):
        place = f"{host}.{DOMAIN}"
        contacts[name] = Contact.objects.create(
            name=name, place=place, encrypted_url=encrypt(f"https://{place}/fictional")
        )
    chat, tickets = contacts.values()
    rows = [
        ("Urgent CVEs", events.CVE, chat, {"threshold": 1}),
        ("Daily CVEs of the production", events.CVE, tickets, {"threshold": 3, "frequency": "day"}),
        ("End of life", events.EOL, tickets, {"frequency": "week"}),
        ("Servers not collected", events.LATE, chat, {}),
    ]
    saved = {}
    for name, template, contact, fields in rows:
        saved[name] = Notification.objects.create(
            name=name, template=template, contact=contact, looked_at=now, **fields
        )
    limited = saved["Daily CVEs of the production"]
    limited.is_limited, limited.next_at = True, _next(now, time(8))
    limited.save()
    limited.tags.set(Tag.objects.filter(name="Production"))
    watch.record_present([row.pk for row in saved.values()])
    sent, failed = Delivery.State.SENT, Delivery.State.FAILED
    late = "Not collected for 3 days"
    for days, name, title, text, state in [  # from the oldest one: the lists follow the keys
        (5, "Urgent CVEs", "3 new CVEs", _cves(3), sent),
        (4, "Daily CVEs of the production", "4 new CVEs", _cves(4), Delivery.State.UNCLEAR),
        (3, "End of life", "3 versions near their end of life", _ends(), sent),
        (2, "Urgent CVEs", "1 new CVE", _cves(1), failed),
        (1, "Servers not collected", "1 server not collected", f"- {late}: 1 server", sent),
        (0, "Urgent CVEs", "2 new CVEs", _cves(2), sent),
    ]:
        date = now - timedelta(days=days, hours=3)
        notification = saved[name]
        messages = {failed: "The site answered with the status 503.", sent: ""}
        Delivery.objects.create(
            contact=notification.contact,
            notification=notification,
            event=notification.template,
            title=title,
            text=text,
            state=state,
            tries=1 if state == sent else 5,
            created_at=date,
            asked_at=date,
            next_try_at=date,
            finished_at=date + timedelta(seconds=2),
            message=messages.get(state, "The site did not answer in time."),
        )


def _next(now, hour):
    return datetime.combine(now.date() + timedelta(days=1), hour, tzinfo=now.tzinfo)


def _cves(number):
    """Text of a message, with CVEs that are really open here."""
    from dashboards import services
    from dashboards.fleet import Fleet

    fleet = Fleet()
    lines = []
    for row in services.cves(fleet, {"priority": "1"})[:number]:
        entry = row.entries[0]
        component = fleet.components[entry.row.component_id]
        lines.append(f"- {row.cve} P1 urgent: {component} {entry.row.version}")
    return "\n".join(lines)


def _ends():
    from dashboards import services
    from dashboards.fleet import Fleet

    fleet, lines = Fleet(), []
    for row in fleet.versions:
        if row.eol.date and row.component.name in ("nginx", "php", "redis", "mongodb_server"):
            lines.append(f"- {row.component} {row.version}: {row.eol.date:%Y-%m-%d}")
    assert services  # noqa: S101
    return "\n".join(lines[:3])


def _backups(now):
    from system.models import Backup, BackupSettings

    BackupSettings.objects.update_or_create(pk=1, defaults={"days": 7})
    for days in (9, 6, 3):
        date = now - timedelta(days=days)
        name = f"lifecycleguard-{date:%Y%m%d-%H%M%S}.dump"
        Backup.objects.create(made_at=date, name=name, size=184_000_000 + days * 91_000)
    date = now - timedelta(hours=9)
    Backup.objects.create(
        made_at=date,
        name=f"lifecycleguard-{date:%Y%m%d-%H%M%S}.dump",
        status=Backup.Status.FAILED,
        failure="The disk of the backups is full.",
    )


def _tokens(now):
    """A digest of random bytes: nobody knows the token, so nobody can use it."""
    from api.models import Token
    from inventory.models import Tag

    expires = (now + timedelta(days=300)).date()
    for name, tags in (("Reporting", ["Production"]), ("Old dashboard", [])):
        token = Token(name=name, created_by="admin", expires_on=expires)
        token.renew()
        token.save()
        token.tags.set(Tag.objects.filter(name__in=tags))


def _old_data(now):
    """As if nothing had been imported for some days: each warning is displayed."""
    from jobs.models import Job
    from lifecycle.models import Import, Product
    from nvd.models import File, State
    from scores.models import EpssFile
    from system.models import Updates

    old = now - timedelta(days=8)
    Import.objects.update(succeeded_at=old, generated_at=old)
    for name in ("confirmed_at", "published_at"):  # the age of the dates of each product
        Product.objects.filter(**{f"{name}__gt": old}).update(**{name: old})
    EpssFile.objects.update(imported_at=old, published_at=old)
    State.objects.update(covered_until=now - timedelta(days=2))
    File.objects.filter(name="2003").update(imported_at=None, failed_at=now, failure="Interrupted.")
    failed = now - timedelta(hours=6)
    job = Job.objects.create(
        type="eol_import",
        status="failed",
        started_at=failed,
        finished_at=failed,
        message="The site did not answer in time.",
    )
    Job.objects.filter(pk=job.pk).update(created_at=failed)  # some pages display this one
    Updates.objects.update_or_create(pk=1, defaults={"versions": ["1.0.1"], "checked_at": now})


STEPS = {"check": check, "import": request_import, "create": create, "finish": finish}
QUESTIONS = {"has-data": has_data, "is-ready": is_ready}


def main(step):
    if step in QUESTIONS:
        return 0 if QUESTIONS[step]() else 3
    try:
        STEPS[step]()
    except NotEmpty as error:
        print(f"Refused. {error} Nothing was changed.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
    django.setup()
    sys.exit(main(sys.argv[1]))
