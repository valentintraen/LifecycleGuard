"""The only way out to other sites, for the jobs of the worker: downloads, and webhooks.
`web` only uses `refusal`, which asks for a name and connects to nothing.

The certificate is always checked, and no redirect is followed. The time and the size are limited.
Error messages never contain text from the other side, nor the password of the proxy.
"""

import base64
import contextlib
import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
import zlib
from dataclasses import dataclass, field

from django.conf import settings

from . import addresses

CONNECT_TIMEOUT = 15
CHUNK = 64 * 1024


class InternetError(Exception):
    """The message can be displayed."""


class Refused(InternetError):
    """The site answered, with another status than 200."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Busy(Refused):
    """The site answered that it could not take the request: it can be sent again."""


class Unclear(InternetError):
    """The request was sent, at least in part, and its result is not known."""


class NotFound(Refused):
    """The site answered, and the file does not exist."""


@dataclass(frozen=True)
class Proxy:
    host: str
    port: int
    username: str = ""
    password: str = field(default="", repr=False)


def tls_context(ca_certificate=""):
    """`ca_certificate`: an authority that is accepted beside the public ones, in PEM."""
    context = ssl.create_default_context()
    if ca_certificate:
        context.load_verify_locations(cadata=ca_certificate)
    return context


@dataclass(frozen=True)
class Response:
    body: bytes
    modified: str = ""  # the header Last-Modified, which is untrusted


def download(host, path, proxy, **limits):
    """Return the body of an HTTPS response, or raise InternetError."""
    return fetch(host, path, proxy, **limits).body


def fetch(host, path, proxy, *, max_bytes, seconds, port=443, max_unpacked=None, headers=None):
    """Like `download`, with the date. With `max_unpacked`, the response can be compressed.

    `headers` can have a secret: they are only sent to `host`, because no redirect is followed.
    """
    return _request(
        lambda connection: _get(
            connection, path, max_bytes, max_unpacked=max_unpacked, more=headers
        ),
        host,
        proxy,
        seconds,
        port,
    )


def save(host, path, proxy, file, *, max_bytes, seconds, port=443):
    """Write the body in `file` as it is received, without keeping it in memory."""
    _request(
        lambda connection: _get(connection, path, max_bytes, file=file), host, proxy, seconds, port
    )


def send(address, method, headers, body, proxy, *, seconds, ca_certificate=""):
    """Send `body` to a site chosen by an admin. The content of the answer is never read.

    `address` has a host, a port and a path. Raise Busy or InternetError when the site did not take
    it, and Unclear when nobody knows.
    """
    started = threading.Event()
    has_agent = any(name.lower() == "user-agent" for name in headers)
    own = {} if has_agent else {"User-Agent": "LifecycleGuard"}

    def write(connection):
        connection.connect()
        started.set()
        connection.request(method, address.path, body, own | headers)
        return connection.getresponse().status

    try:
        context = tls_context(ca_certificate)
        _check_written(address.host, proxy)
        status = _request(write, address.host, proxy, seconds, address.port, context, True)
    except InternetError as error:
        if started.is_set():
            raise Unclear(f"{error} The message was perhaps received.") from None
        raise
    if 300 <= status < 400:
        raise Refused("The site answered with a redirect, which is not followed.")
    if status in (429, 503):
        raise Busy(f"The site answered with the status {status}.")
    if status >= 500:  # it may have failed after taking it, or behind a proxy
        text = f"The site answered with the status {status}. The message was perhaps received."
        raise Unclear(text)
    if not 200 <= status < 300:
        raise Refused(f"The site answered with the status {status}.")


def refusal(host, port, proxy):
    """Why a message is never sent to this site, or "". With a proxy, only it knows the address.

    A name that nobody knows here is accepted: the worker checks it again at each sending.
    """
    try:
        _check_written(host, proxy)
        if not proxy:
            _checked(host, port)
    except Refused as error:
        return str(error)
    except (OSError, UnicodeError):
        return ""
    return ""


def _check_written(host, proxy):
    """An address in the place of the name. Those of this machine are not known by a proxy."""
    _check(addresses.written(host), is_near=not proxy)


def _check(found, is_near=True):
    try:
        own = ()
        if is_near and settings.REFUSE_OWN_NETWORKS:
            own = addresses.own_networks()
            # Always private: without any private address, no name has to be asked for.
            if any(ipaddress.ip_address(address).is_private for address in found):
                own += addresses.machine()
    except (OSError, ValueError):
        raise Busy(addresses.UNREADABLE) from None  # nothing is known of the address: tried again
    if any(addresses.is_refused(address, own) for address in found):
        raise Refused(addresses.REFUSED)


def _checked(host, port):
    """The addresses of a name, when all of them are accepted."""
    found = addresses.resolve(host, port)
    try:
        _check(found)
    except Refused as error:  # a name can have a wrong answer for a moment: tried again
        raise Busy(str(error)) from None
    return found


def _connect(place, timeout, source_address=None):
    """Connect to an address that was checked: the name is only read once."""
    host, port = place
    failure = OSError("no address")
    for address in _checked(host, port):
        try:
            return socket.create_connection((address, port), timeout)
        except OSError as error:
            failure = error
    raise failure


def _request(get, host, proxy, seconds, port, context=None, is_checked=False):
    entry = (proxy.host, proxy.port) if proxy else (host, port)
    timeout = min(CONNECT_TIMEOUT, seconds)
    connection = http.client.HTTPSConnection(
        *entry, timeout=timeout, context=context or tls_context()
    )
    if is_checked and not proxy:
        connection._create_connection = _connect  # the only way of http.client to choose it
    if proxy:
        headers = {}
        if proxy.username:
            credentials = f"{proxy.username}:{proxy.password}".encode()
            headers["Proxy-Authorization"] = f"Basic {base64.b64encode(credentials).decode()}"
        connection.set_tunnel(host, port, headers)
    deadline, finished = time.monotonic() + seconds, threading.Event()
    watchdog = threading.Thread(target=_stop, args=(connection, deadline, finished), daemon=True)
    watchdog.start()
    try:
        response = get(connection)
        # Headers that were cut look like a complete response.
        if time.monotonic() >= deadline:
            raise TimeoutError
        return response
    except (OSError, http.client.HTTPException, ValueError, zlib.error) as error:
        is_late = isinstance(error, TimeoutError) or time.monotonic() >= deadline
        source = "proxy, or the site behind it," if proxy else "site"
        late = f"The {source} did not answer in time."
        message = late if is_late else _describe(error, proxy)
        # Without the cause: it can contain text sent by the proxy or by the site.
        raise InternetError(message) from None
    finally:
        finished.set()
        connection.close()


def _stop(connection, deadline, finished):
    """Cut the connection at the deadline: a socket only limits the time between two packets."""
    while not finished.wait(max(deadline - time.monotonic(), 0.2)):
        if connection.sock:
            with contextlib.suppress(OSError):
                socket.socket.shutdown(connection.sock, socket.SHUT_RDWR)


def _get(connection, path, max_bytes, *, max_unpacked=None, file=None, more=None):
    headers = {"User-Agent": "LifecycleGuard", "Accept": "application/json, */*;q=0.5"}
    headers |= more or {}
    if max_unpacked:
        headers["Accept-Encoding"] = "gzip"
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    if 300 <= response.status < 400:
        raise InternetError("The site answered with a redirect, which is not followed.")
    if response.status == 404:
        raise NotFound("The site answered with the status 404.", 404)
    if response.status != 200:
        text = f"The site answered with the status {response.status}."
        raise Refused(text, response.status)
    encoding = response.getheader("Content-Encoding", "identity").lower()
    if encoding != "identity" and not (encoding == "gzip" and max_unpacked):
        raise InternetError("The site sent a compressed response, which is not accepted.")
    unpacker = zlib.decompressobj(zlib.MAX_WBITS | 16) if encoding == "gzip" else None
    body, received = bytearray(), 0
    while part := response.read(min(CHUNK, max_bytes + 1 - received)):
        received += len(part)
        if file:
            _write(file, part)
        else:
            # A few bytes can unpack to gigabytes: never more than the limit is unpacked.
            body += unpacker.decompress(part, max_unpacked + 1 - len(body)) if unpacker else part
        if received > max_bytes or (unpacker and len(body) > max_unpacked):
            raise InternetError("The response is too large.")
    is_cut = unpacker and (not unpacker.eof or unpacker.unused_data)
    is_empty = not (received if file else body)
    if response.length or is_empty or is_cut:  # `length` is what is still expected
        raise http.client.IncompleteRead(b"")
    return Response(bytes(body), response.getheader("Last-Modified", ""))


def _write(file, part):
    try:
        file.write(part)
    except OSError:  # not a failure of the site
        raise InternetError("The file could not be saved on the disk of the worker.") from None


def _describe(error, proxy):
    if isinstance(error, ssl.SSLCertVerificationError):
        return "The certificate of the site is not valid. Nothing was sent."
    if isinstance(error, ssl.SSLError):
        return "No secure connection could be established with the site."
    if isinstance(error, http.client.HTTPException | zlib.error):
        return "The response is incomplete or not valid."
    # The only trace of the answer of a proxy left by http.client.
    if refusal := re.match(r"Tunnel connection failed: (\d{3})\b", str(error)):
        if refusal[1] == "407":
            return "The proxy refused the username or password."
        return f"The proxy refused the connection, with the status {refusal[1]}."
    return f"The {'proxy' if proxy else 'site'} could not be reached."
