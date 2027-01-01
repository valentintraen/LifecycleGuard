"""SSH connection. No credentials are sent before the host key matches the approved one."""

import io
import socket
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field

import paramiko

from .models import ConnectionStatus as Status

TOTAL_TIMEOUT = 25
CONNECT_TIMEOUT = 8
MAX_OUTPUT = 5_000_000
RSA_ALGORITHMS = ("rsa-sha2-512", "rsa-sha2-256")


@dataclass(frozen=True)
class Credentials:
    username: str
    password: str = field(default="", repr=False)
    private_key: str = field(default="", repr=False)
    passphrase: str = field(default="", repr=False)


@dataclass(frozen=True)
class Target:
    address: str
    port: int
    host_key: str
    has_profile: bool  # without one, the server is not contacted at all
    # Called only once the host key is verified; returns None if the profile was removed since.
    get_credentials: Callable[[], Credentials | None]


class ConnectionFailed(Exception):
    def __init__(self, status, host_key=""):
        super().__init__(status)
        self.status = status
        self.host_key = host_key


class _Deadline:
    def __init__(self, seconds):
        self.end = time.monotonic() + seconds

    def left(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise ConnectionFailed(Status.TIMEOUT)
        return left


def _load_key(credentials):
    for key_class in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
        try:
            return key_class.from_private_key(
                io.StringIO(credentials.private_key), credentials.passphrase or None
            )
        except (paramiko.SSHException, ValueError, TypeError, IndexError):
            continue  # another type of key, or a wrong passphrase
    raise ConnectionFailed(Status.BAD_SECRET)


def _negotiate(target, deadline, key_type=None):
    """Open an encrypted session, without logging in."""
    timeout = min(CONNECT_TIMEOUT, deadline.left())
    sock = socket.create_connection((target.address, target.port), timeout)
    try:
        transport = paramiko.Transport(sock)
    except BaseException:
        sock.close()
        raise
    try:
        if key_type:
            # A server has several host keys: ask for the approved type.
            wanted = RSA_ALGORITHMS if key_type == "ssh-rsa" else (key_type,)
            transport.get_security_options().key_types = wanted
        transport.banner_timeout = transport.handshake_timeout = deadline.left()
        transport.start_client(timeout=deadline.left())
        if not transport.initial_kex_done:
            raise TimeoutError
        return transport
    except BaseException:
        transport.close()
        raise


def _open_verified(target, deadline):
    approved_type = target.host_key.split()[0] if target.host_key else None
    try:
        transport = _negotiate(target, deadline, approved_type)
    except paramiko.ssh_exception.IncompatiblePeer:
        if not approved_type:
            raise
        # The server no longer has a key of the approved type: find out which one it presents.
        transport = _negotiate(target, deadline)
    key = transport.get_remote_server_key()
    presented = f"{key.get_name()} {key.get_base64()}"
    if presented != target.host_key:
        transport.close()
        changed = Status.HOST_KEY_CHANGED if target.host_key else Status.HOST_KEY_NEW
        raise ConnectionFailed(changed, presented)
    return transport


def _log_in(transport, credentials, deadline):
    key = _load_key(credentials) if credentials.private_key else None
    transport.auth_timeout = deadline.left()
    try:
        if key:
            transport.auth_publickey(credentials.username, key)
        else:
            transport.auth_password(credentials.username, credentials.password)
    except paramiko.AuthenticationException:
        deadline.left()  # Paramiko reports a timeout as a refusal
        raise ConnectionFailed(Status.AUTH_FAILED) from None
    if not transport.is_authenticated():  # a second factor is required
        raise ConnectionFailed(Status.AUTH_FAILED)


@dataclass(frozen=True)
class Output:
    exit_status: int = -1  # -1 if the server did not send it
    text: str = ""
    errors: str = ""
    is_truncated: bool = False
    timed_out: bool = False


class Session:
    def __init__(self, transport, deadline):
        self.transport = transport
        self.deadline = deadline

    def run(self, command, seconds=None, limit=None):
        """Run a command of the application. Never build it from a value read on a server.

        After `seconds`, only this command is abandoned; the session can still be used.
        """
        try:
            channel = self.transport.open_session(timeout=self.deadline.left())
            channel.settimeout(self.deadline.left())
            channel.exec_command(command)
        except paramiko.SSHException:
            self.deadline.left()
            raise ConnectionFailed(Status.COMMAND_FAILED) from None
        limit = limit or MAX_OUTPUT
        end = time.monotonic() + (seconds or self.deadline.left())
        text, errors = bytearray(), bytearray()

        def output(**fields):
            decoded = (bytes(data[:limit]).decode(errors="replace") for data in (text, errors))
            return Output(-1, *decoded, **fields) if fields else decoded

        with channel:
            while True:
                # Read before the data: nothing can arrive after the end.
                ended = channel.closed or (channel.eof_received and channel.exit_status_ready())
                is_idle = True
                while channel.recv_ready() and len(text) <= limit:
                    text += channel.recv(65536)
                    is_idle = False
                while channel.recv_stderr_ready() and len(errors) <= limit:
                    errors += channel.recv_stderr(65536)
                    is_idle = False
                if max(len(text), len(errors)) > limit:
                    return output(is_truncated=True)
                if ended:
                    return Output(channel.exit_status, *output())
                self.deadline.left()
                if time.monotonic() > end:
                    return output(timed_out=True)
                if is_idle:
                    time.sleep(0.01)


@contextmanager
def connect(target, seconds=TOTAL_TIMEOUT):
    """Yield a Session, or raise ConnectionFailed."""
    if not target.has_profile:
        raise ConnectionFailed(Status.NO_PROFILE)
    deadline = _Deadline(seconds)
    transport = None
    try:
        transport = _open_verified(target, deadline)
        credentials = target.get_credentials()
        if credentials is None:
            raise ConnectionFailed(Status.NO_PROFILE)
        _log_in(transport, credentials, deadline)
        yield Session(transport, deadline)
    except TimeoutError:
        raise ConnectionFailed(Status.TIMEOUT) from None
    except (paramiko.SSHException, EOFError):
        deadline.left()
        raise ConnectionFailed(Status.NOT_SSH) from None
    except socket.gaierror:
        raise ConnectionFailed(Status.UNKNOWN_NAME) from None
    except OSError:
        raise ConnectionFailed(Status.UNREACHABLE) from None
    finally:
        if transport:
            transport.close()


def check(target, seconds=TOTAL_TIMEOUT):
    """Log in and run a command that does nothing. Return the status and any unapproved key."""
    try:
        with connect(target, seconds) as session:
            if session.run("true").exit_status != 0:
                raise ConnectionFailed(Status.COMMAND_FAILED)
    except ConnectionFailed as failure:
        return failure.status, failure.host_key
    return Status.OK, ""
