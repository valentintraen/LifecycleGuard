import logging
from dataclasses import dataclass
from datetime import datetime

from cryptography.fernet import InvalidToken
from django.db import DatabaseError, connection, transaction
from django.db.models import Count
from django.utils import timezone

from audit.changes import delete, save_form
from audit.log import record
from config.crypto import decrypt

from . import ssh
from .models import CONNECTION_HELP, ConnectionStatus, Server, ServerTag, SSHProfile, Tag
from .rules import fingerprint, host_key_file, summary

DECOMMISSION = ["decommissioned_at", "decommissioned_by", "decommissioned_by_name"]
logger = logging.getLogger(__name__)

# Functions of the other applications that give what is limited to a tag, with its kind.
TAG_USES = []

# Results that can only be reached once the server has presented its approved key.
HOST_KEY_VERIFIED = {
    ConnectionStatus.OK,
    ConnectionStatus.BAD_SECRET,
    ConnectionStatus.AUTH_FAILED,
    ConnectionStatus.COMMAND_FAILED,
}


# Tags

EXPRESSION_TIME = "1s"
_TAGS_LOCK = 0x4C434754  # any number that nothing else uses


class WrongExpression(Exception):
    pass


def _lock_tags():
    """One change at a time between the names of the servers and the expressions of the tags.

    Otherwise, a server and a tag saved together would not see each other. To take before any other
    lock.
    """
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [_TAGS_LOCK])


def _in_time(read):
    """The answer of `read`, or WrongExpression when PostgreSQL refuses it or stops it."""
    try:
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SELECT current_setting('statement_timeout')")
            [former] = cursor.fetchone()
            cursor.execute("SELECT set_config('statement_timeout', %s, true)", [EXPRESSION_TIME])
            answer = read(cursor)
            cursor.execute("SELECT set_config('statement_timeout', %s, true)", [former])
            return answer
    except DatabaseError as error:
        raise WrongExpression from error


def named(expression, servers=None):
    """Keys of the servers whose name matches. Raise WrongExpression.

    By PostgreSQL and not by Python, which cannot stop an expression that takes hours.
    """
    if not expression:
        return set()
    servers = Server.objects.all() if servers is None else servers
    found = servers.filter(name__iregex=expression).values_list("pk", flat=True)
    return _in_time(lambda cursor: set(found))


def failing_tags(names):
    """Names of the tags whose expression cannot be evaluated on these names of servers.

    It worked when it was saved. Asked before a server is saved: it must not miss a tag silently.
    """

    def read(cursor):
        cursor.execute("SELECT count(*) FROM unnest(%s::text[]) AS name WHERE name ~* %s", asked)

    failing = []
    for tag in Tag.objects.exclude(expression=""):
        asked = [list(names), tag.expression]
        try:
            _in_time(read)
        except WrongExpression:
            failing.append(tag.name)
    return failing


def preview(tag, expression):
    """What an expression would change: (servers that match, that gain the tag, that lose it)."""
    found = named(expression)
    links = {link.server_id: link for link in ServerTag.objects.filter(tag=tag)} if tag.pk else {}
    lost = {pk for pk, link in links.items() if not link.by_person and pk not in found}
    names = Server.objects.in_bulk(found | lost)
    return [
        sorted((names[pk].label for pk in keys if pk in names), key=str.lower)
        for keys in (found, found - set(links), lost)
    ]


def follow_names(tag=None, servers=None):
    """Give the tags to the servers whose name matches, and take back what no longer does.

    For one tag, or for some servers. What a person gave stays. Return the names of the servers
    that gained and lost a tag. Raise WrongExpression, and then nothing must be saved.
    """
    tags = [tag] if tag else Tag.objects.exclude(expression="")
    keys = None if servers is None else [server.pk for server in servers]
    servers = Server.objects.all() if keys is None else Server.objects.filter(pk__in=keys)
    gained, lost = set(), set()
    for one in tags:
        found = named(one.expression, servers)
        links = ServerTag.objects.filter(tag=one, server__in=servers)
        known = {link.server_id: link for link in links}
        new = found - set(known)
        ServerTag.objects.bulk_create(
            ServerTag(server_id=pk, tag=one, by_person=False, by_name=True) for pk in new
        )
        links.filter(server__in=found, by_name=False).update(by_name=True)
        over = links.filter(by_name=True).exclude(server__in=found)
        gone = set(over.filter(by_person=False).values_list("server", flat=True))
        over.filter(by_person=False).delete()
        over.update(by_name=False)
        gained, lost = gained | new, lost | gone
    names = dict(Server.objects.filter(pk__in=gained | lost).values_list("pk", "name"))
    return [sorted((names[pk] for pk in keys), key=str.lower) for keys in (gained, lost)]


def give_tags(server, tags):
    """The tags chosen by a person for a server. Those that its name gives stay."""
    links, chosen = ServerTag.objects.filter(server=server), {tag.pk for tag in tags}
    others = links.exclude(tag__in=chosen)
    others.filter(by_name=False).delete()
    others.update(by_person=False)
    links.filter(tag__in=chosen).update(by_person=True)
    known = set(links.values_list("tag", flat=True))
    ServerTag.objects.bulk_create(ServerTag(server=server, tag_id=pk) for pk in chosen - known)


def uses(tags):
    """What is limited to these tags, such as a schedule."""
    return sorted({name for tag in tags for find in TAG_USES for name in find(tag)})


def next_color():
    """The least used one, so that two tags have the same color as late as possible."""
    used = dict(Tag.objects.order_by().values_list("color").annotate(number=Count("pk")))
    return min(Tag.Color.values, key=lambda color: used.get(color, 0))


@transaction.atomic
def save_tag(author, form):
    _lock_tags()
    changes = {}
    return save_form(author, form, extra=changes, after=lambda tag: changes.update(_follow(tag)))


def _follow(tag):
    gained, lost = follow_names(tag=tag)
    found = {"given to": summary(gained), "taken from": summary(lost)}
    return {name: text for name, text in found.items() if text}


def _given_by_name(server):
    links = ServerTag.objects.filter(server=server, by_name=True).select_related("tag")
    return {link.tag for link in links}


@transaction.atomic
def save_server(author, form):
    """`form.gained_tags` and `form.lost_tags`: what the new name changes."""
    _lock_tags()
    before = _given_by_name(form.instance) if form.instance.pk else set()
    server = save_form(author, form, after=lambda server: follow_names(servers=[server]))
    after = _given_by_name(server)
    form.gained_tags, form.lost_tags = after - before, before - set(server.tags.all())
    return server


@transaction.atomic
def delete_server(author, server, extra=None):
    _lock_tags()
    delete(author, server, extra)


@transaction.atomic
def decommission(author, pk):
    """Return False if somebody did it meanwhile. A collection that saves its result ends first."""
    server = Server.objects.select_for_update().get(pk=pk)
    if server.decommissioned_at:
        return False
    server.decommissioned_at, server.decommissioned_by = timezone.now(), author
    server.decommissioned_by_name = author.get_username()
    server.save(update_fields=DECOMMISSION)
    record(author, "server decommissioned", server)
    return True


@transaction.atomic
def return_to_service(author, pk):
    """Who decommissioned it, and when, stay in the audit log."""
    server = Server.objects.select_for_update().get(pk=pk)
    if not server.decommissioned_at:
        return False
    details = {"decommissioned on": f"{server.decommissioned_at:%Y-%m-%d}"}
    server.decommissioned_at = server.decommissioned_by = None
    server.decommissioned_by_name = ""
    server.save(update_fields=DECOMMISSION)
    record(author, "server returned to service", server, details)
    return True


@transaction.atomic
def add_servers(author, lines, profile, tags):
    """All or nothing, with one audit entry per server."""
    _lock_tags()
    servers = [
        Server.objects.create(name=line.name, address=line.address, port=line.port, profile=profile)
        for line in lines
    ]
    for server in servers:
        give_tags(server, tags)
    follow_names(servers=servers)
    for server in servers:
        details = {name: value for name, value in server.audit_fields().items() if value}
        record(author, "server created", server, details)


@transaction.atomic
def delete_tag(author, tag, extra=None):
    _lock_tags()
    delete(author, tag, extra)


def save_profile(author, form):
    return save_form(author, form, extra=form.secret_changes)


def _credentials(profile, host_key, is_automatic):
    """Called by ssh.py once the server has presented `host_key`."""
    if profile is None:
        return None
    if is_automatic and not profile.trusts_first_contact:
        raise ssh.ConnectionFailed(ConnectionStatus.HOST_KEY_NEW, host_key)
    try:
        secret = decrypt(profile.encrypted_secret)
        passphrase = decrypt(profile.encrypted_passphrase) if profile.encrypted_passphrase else ""
    except InvalidToken:
        logger.error("SSH profile %s cannot be decrypted: check ENCRYPTION_KEY", profile.pk)
        raise ssh.ConnectionFailed(ConnectionStatus.BAD_SECRET) from None
    if profile.auth_type == SSHProfile.Auth.KEY:
        return ssh.Credentials(profile.username, private_key=secret, passphrase=passphrase)
    return ssh.Credentials(profile.username, password=secret)


class NotInService(Exception):
    """A decommissioned server is never contacted, whatever the caller forgot to check."""


def ssh_target(server):
    if server.decommissioned_at:
        raise NotInService(server.name)

    def credentials():
        return _credentials(server.profile, server.host_key, server.host_key_is_automatic)

    has_profile = server.profile_id is not None
    return ssh.Target(server.address, server.port, server.host_key, has_profile, credentials)


def _accepts_first_key(status, host_key, profile):
    """Only when no key was ever accepted: a changed key always waits for an admin."""
    is_first = status == ConnectionStatus.HOST_KEY_NEW and not host_key
    return is_first and profile is not None and profile.trusts_first_contact


def _accept_first_key(author, server, host_key):
    server.host_key, server.host_key_is_automatic, server.pending_host_key = host_key, True, ""
    server.save(update_fields=["host_key", "host_key_is_automatic", "pending_host_key"])
    details = {"host key": server.fingerprint}
    record(author, "host key accepted at first contact", server, details)


def contact(author, server, attempt, on_success=None):
    """Contact a server and save the state of its connection.

    `attempt` receives the target and returns a status and any unapproved key. `on_success` receives
    the locked server, in the transaction that saves the state.
    Return the status, or None if the server was modified meanwhile: the result is then void.
    With a private key, the first host key presented is accepted, then the attempt is made again.
    """
    status, presented_key = attempt(ssh_target(server))
    now = timezone.now()
    with transaction.atomic():
        servers = Server.objects.select_for_update(of=["self"]).select_related("profile")
        current = servers.filter(pk=server.pk).first()
        tested = ["address", "port", "host_key", "profile_id"]
        if not current or current.decommissioned_at:
            return None
        if any(getattr(current, f) != getattr(server, f) for f in tested):
            return None
        is_accepted = _accepts_first_key(status, current.host_key, current.profile)
        if is_accepted:
            _accept_first_key(author, current, presented_key)
        else:
            _save_connection(author, current, status, presented_key, now)
            if status == ConnectionStatus.OK and on_success:
                on_success(current)
    # Outside the transaction, which must not last as long as a connection.
    return contact(author, current, attempt, on_success) if is_accepted else status


def _save_connection(author, server, status, presented_key, now):
    if (status, server.connection_status) == (
        ConnectionStatus.NO_PROFILE,
        ConnectionStatus.HOST_KEY_CHANGED,
    ):
        return  # nothing was contacted: what is known of its key matters more
    newly_changed = status != server.connection_status
    if status == ConnectionStatus.HOST_KEY_CHANGED and newly_changed:
        details = {"host key": [server.fingerprint, fingerprint(presented_key)]}
        record(author, "host key change detected", server, details)
    server.connection_status, server.tested_at = status, now
    fields = ["connection_status", "tested_at"]
    if presented_key:
        server.pending_host_key = presented_key
        fields.append("pending_host_key")
    elif status in HOST_KEY_VERIFIED:
        server.pending_host_key = ""
        fields.append("pending_host_key")
    if status == ConnectionStatus.OK:
        server.last_contact = now
        fields.append("last_contact")
    server.save(update_fields=fields)


def test_connection(author, server):
    """See contact()."""
    return contact(author, server, lambda target: ssh.check(target))


@dataclass
class Draft:
    """A server that is tested before being saved. Kept in the session of its author.

    Its fields have the same meaning as those of a saved server.
    """

    address: str
    port: int
    profile_id: int | None = None
    host_key: str = ""
    host_key_is_automatic: bool = False
    pending_host_key: str = ""
    connection_status: str = ""
    tested_at: str = ""

    def is_for(self, address, port):
        return (self.address, self.port) == (address, port)

    @property
    def pending_fingerprint(self):
        return fingerprint(self.pending_host_key)

    @property
    def pending_host_key_file(self):
        return host_key_file(self.pending_host_key)

    @property
    def label(self):
        return ConnectionStatus(self.connection_status).label

    @property
    def help(self):
        return CONNECTION_HELP[self.connection_status]


def test_draft(draft, profile):
    """Same rules as for a saved server."""

    def credentials():
        return _credentials(profile, draft.host_key, draft.host_key_is_automatic)

    has_profile = profile is not None
    target = ssh.Target(draft.address, draft.port, draft.host_key, has_profile, credentials)
    status, presented_key = ssh.check(target)
    if _accepts_first_key(status, draft.host_key, profile):
        draft.host_key, draft.host_key_is_automatic, draft.pending_host_key = (
            presented_key,
            True,
            "",
        )
        return test_draft(draft, profile)
    draft.connection_status, draft.tested_at = status.value, timezone.now().isoformat()
    draft.profile_id = profile.pk if profile else None
    if presented_key:
        draft.pending_host_key = presented_key
    elif status in HOST_KEY_VERIFIED:
        draft.pending_host_key = ""


def approve_draft(author, draft, name, expected):
    """Logged at once: a password may be sent, even if the server is never saved."""
    if not draft.pending_host_key or draft.pending_fingerprint != expected:
        return False
    draft.host_key, draft.host_key_is_automatic = draft.pending_host_key, False
    draft.pending_host_key = ""
    server = Server(name=name or draft.address, address=draft.address, port=draft.port)
    details = {"address": draft.address, "port": draft.port, "host key": expected}
    record(author, "host key approved", server, details)
    return True


def create_server(author, form, draft=None):
    """Keep the result of the test made before saving, if it is about the same server."""
    server = form.instance
    if draft and draft.is_for(server.address, server.port):
        server.host_key = draft.host_key
        server.host_key_is_automatic = draft.host_key_is_automatic
        server.pending_host_key = draft.pending_host_key
        if draft.connection_status and draft.profile_id == server.profile_id:
            server.connection_status = draft.connection_status
            server.tested_at = datetime.fromisoformat(draft.tested_at)
            if draft.connection_status == ConnectionStatus.OK:
                server.last_contact = server.tested_at
    return save_server(author, form)


@transaction.atomic
def approve_host_key(author, pk, expected):
    """Approve the pending key, only if it is still the one the admin compared."""
    server = Server.objects.select_for_update().get(pk=pk)
    if server.decommissioned_at or not server.pending_host_key:
        return False
    if server.pending_fingerprint != expected:
        return False
    details = {"host key": [server.fingerprint, server.pending_fingerprint]}
    server.host_key, server.pending_host_key = server.pending_host_key, ""
    server.host_key_is_automatic, server.connection_status = False, ""
    server.save(
        update_fields=[
            "host_key",
            "host_key_is_automatic",
            "pending_host_key",
            "connection_status",
        ]
    )
    record(author, "host key approved", server, details)
    return True
