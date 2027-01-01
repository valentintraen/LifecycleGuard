"""The HTTPS client, against a real TLS server and a real proxy on this machine."""

import base64
import gzip
import logging
import time
import tracemalloc
from pathlib import Path

import pytest

from config_store import internet
from config_store.internet import InternetError, Proxy, download

from . import https_server
from .https_server import HTTPSServer, write_certificate

CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
LIMITS = {"max_bytes": 1000, "seconds": 5}


def ok(body, *headers):
    lines = ["HTTP/1.1 200 OK", f"Content-Length: {len(body)}", *headers, "", ""]
    return [("\r\n".join(lines)).encode() + body]


@pytest.fixture
def servers():
    started = []
    yield started
    for server in started:
        server.close()


@pytest.fixture
def serve(servers, tmp_path, monkeypatch):
    """Start a server whose certificate is trusted, as the one of a public authority."""

    def start(reply, name="127.0.0.1", days=1, trusted=True):
        certificate = write_certificate(tmp_path / f"{len(servers)}.pem", name, days)
        if trusted:
            with (tmp_path / "authorities.pem").open("ab") as authorities:
                authorities.write(certificate.read_bytes())
            monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "authorities.pem"))
        servers.append(HTTPSServer(certificate, reply))
        return servers[-1]

    return start


def fetch(server, host="127.0.0.1", proxy=None, **limits):
    return download(host, "/data", proxy, port=server.port, **(LIMITS | limits))


def test_response_and_exact_request(serve):
    server = serve(ok(b"hello"))
    assert fetch(server) == b"hello"
    lines = server.requests[0].split("\r\n")
    assert lines[0] == "GET /data HTTP/1.1"
    # Nothing about this installation: no name, version or component.
    assert sorted(filter(None, lines[1:])) == [
        "Accept-Encoding: identity",
        "Accept: application/json, */*;q=0.5",
        f"Host: 127.0.0.1:{server.port}",
        "User-Agent: LifecycleGuard",
    ]


@pytest.mark.parametrize(
    "options", [{"trusted": False}, {"name": "example.com"}, {"days": -1}], ids=str
)
def test_wrong_certificate_is_refused(serve, options):
    server = serve(ok(b"hello"), **options)
    with pytest.raises(InternetError, match="certificate"):
        fetch(server)
    assert not any(server.requests)


@pytest.mark.parametrize("status", ["301 Moved", "302 Found", "307 Temporary", "308 Permanent"])
def test_redirect_is_never_followed(serve, status):
    other = serve(ok(b"other"))
    for host in ("127.0.0.1", "example.com"):
        location = f"https://{host}:{other.port}/"
        server = serve([f"HTTP/1.1 {status}\r\nLocation: {location}\r\n\r\n".encode()])
        with pytest.raises(InternetError, match="redirect") as error:
            fetch(server)
        assert host not in str(error.value)
    assert not other.requests


@pytest.mark.parametrize("status", ["404 Not Found", "429 Slow down", "500 Error", "204 Empty"])
def test_only_200_is_accepted(serve, status):
    server = serve([f"HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n".encode()])
    with pytest.raises(InternetError, match=status[:3]):
        fetch(server)


def test_size_is_limited(serve):
    assert len(fetch(serve(ok(b"x" * 1000)))) == 1000
    announced = serve(ok(b"x" * 1001))
    hidden = serve([b"HTTP/1.1 200 OK\r\n\r\n", *[b"x" * 100] * 50])
    chunked = serve([CHUNKED + b"400\r\n" + b"x" * 1024])
    for server in (announced, hidden, chunked):
        with pytest.raises(InternetError, match="too large"):
            fetch(server)


def test_truncated_response_is_refused(serve):
    [reply] = ok(b"x" * 100)
    headers = b"HTTP/1.1 200 OK\r\nContent-"
    for cut in (reply[:-1], CHUNKED + b"64\r\nxxx", headers):
        server = serve([cut])
        with pytest.raises(InternetError, match="incomplete"):
            fetch(server)


def test_compressed_response_is_refused(serve):
    with pytest.raises(InternetError, match="compressed"):
        fetch(serve(ok(b"x", "Content-Encoding: gzip")))


GZIP = "Content-Encoding: gzip"


def test_compressed_response_is_accepted_on_request(serve):
    server = serve(ok(gzip.compress(b"x" * 5000), GZIP, "Last-Modified: today"))
    response = internet.fetch(
        "127.0.0.1", "/", None, port=server.port, max_bytes=100, seconds=5, max_unpacked=5000
    )
    assert (response.body, response.modified) == (b"x" * 5000, "today")
    assert "Accept-Encoding: gzip" in server.requests[0]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (gzip.compress(b"\0" * 50_000_000), "too large"),  # a bomb: 50 MB in 50 kB
        (gzip.compress(b"x" * 5001), "too large"),
        (gzip.compress(b"x" * 5000)[:-1], "incomplete"),
        (gzip.compress(b"x") + b"more", "incomplete"),
        (gzip.compress(b""), "incomplete"),
        (b"not compressed", "incomplete"),
    ],
    ids=["bomb", "limit", "cut", "followed", "empty", "false"],
)
def test_unpacked_size_is_limited(serve, body, message):
    tracemalloc.start()
    with pytest.raises(InternetError, match=message):
        fetch(serve(ok(body, GZIP)), max_bytes=100_000, max_unpacked=5000)
    assert tracemalloc.get_traced_memory()[1] < 5_000_000
    tracemalloc.stop()


@pytest.mark.parametrize(
    "reply",
    [
        [10],
        [b"HTTP/1.1 200 OK\r\n", *[b"X-Slow: 1\r\n", 0.2] * 50],
        [b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n", *[b"x", 0.2] * 50],
    ],
    ids=["silent", "slow headers", "slow body"],
)
def test_total_time_is_limited(serve, reply):
    server = serve(reply)
    start = time.monotonic()
    with pytest.raises(InternetError, match="in time"):
        fetch(server, seconds=1)
    assert time.monotonic() - start < 3


class NotTLS(https_server.Server):
    def handle(self, client):
        client.recv(10)
        client.sendall(b"HTTP/1.1 400 Bad request\r\n\r\n")


def test_unreachable_and_not_tls(servers):
    plain = NotTLS()
    servers.append(plain)
    with pytest.raises(InternetError, match="secure connection"):
        fetch(plain)
    plain.close()
    with pytest.raises(InternetError, match="could not be reached"):
        fetch(plain)


# Proxy


@pytest.fixture
def through(serve, servers):
    """A server only known by the proxy, and this proxy."""

    def start(status=""):
        server = serve(ok(b"hello"), name="data.example.com")
        servers.append(https_server.Proxy(server.port, status))
        return server, servers[-1]

    return start


def test_proxy_only_sees_the_host_name(through):
    server, proxy = through()
    settings = Proxy("127.0.0.1", proxy.port, "bob", "fictional-password")
    assert fetch(server, "data.example.com", settings) == b"hello"
    [request] = proxy.requests
    assert request.startswith(f"CONNECT data.example.com:{server.port} HTTP/1.")
    credentials = base64.b64encode(b"bob:fictional-password").decode()
    assert f"Proxy-Authorization: Basic {credentials}\r\n" in request
    assert "/data" not in request
    assert "Proxy-Authorization" not in server.requests[0]


def test_proxy_without_password(through):
    server, proxy = through()
    assert fetch(server, "data.example.com", Proxy("127.0.0.1", proxy.port)) == b"hello"
    assert "Authorization" not in proxy.requests[0]


@pytest.mark.parametrize(
    ("status", "message"),
    [("407 secret text", "username or password"), ("403 secret text", "refused.*403")],
)
def test_refusal_of_the_proxy(through, status, message, caplog):
    caplog.set_level(logging.DEBUG)
    server, proxy = through(status)
    with pytest.raises(InternetError, match=message) as error:
        fetch(server, "data.example.com", Proxy("127.0.0.1", proxy.port, "bob", "s3cret-word"))
    assert not server.requests  # no direct attempt
    text = f"{error.value!r} {error.value.__cause__} {caplog.text}"
    assert "s3cret-word" not in text and "secret text" not in text


def test_unreachable_proxy_is_not_bypassed(serve, servers):
    server = serve(ok(b"hello"))
    closed = https_server.Proxy(1)
    closed.close()
    with pytest.raises(InternetError, match="proxy could not be reached"):
        fetch(server, proxy=Proxy("127.0.0.1", closed.port))
    assert not server.requests


def test_silent_proxy_is_named(serve, servers):
    silent = serve([10])
    proxy = https_server.Proxy(silent.port)
    servers.append(proxy)
    with pytest.raises(InternetError, match="proxy, or the site behind it, did not answer"):
        fetch(silent, proxy=Proxy("127.0.0.1", proxy.port), seconds=1)


def test_save_writes_the_file_as_it_is_received(serve, tmp_path):
    def get(reply, file, **limits):
        port = serve(reply).port
        return internet.save("127.0.0.1", "/data", None, file, port=port, **(LIMITS | limits))

    with (tmp_path / "data").open("w+b") as file:
        get(ok(b"x" * 900), file)
        file.seek(0)
        assert file.read() == b"x" * 900
        with pytest.raises(InternetError, match="too large"):
            get(ok(b"x" * 1001), file, max_bytes=1000)
        for reply in (ok(b""), [ok(b"hello")[0][:-2]]):
            with pytest.raises(InternetError, match="incomplete"):
                get(reply, file)
    with Path("/dev/full").open("wb", buffering=0) as full:
        with pytest.raises(InternetError, match="disk of the worker"):
            get(ok(b"hello"), full)


def test_missing_file_is_told_apart(serve):
    with pytest.raises(internet.NotFound, match="404"):
        fetch(serve([b"HTTP/1.1 404 Not Found\r\nContent-Length: 1\r\n\r\nx"]))
    with pytest.raises(InternetError) as caught:
        fetch(serve([b"HTTP/1.1 403 Forbidden\r\nContent-Length: 1\r\n\r\nx"]))
    assert not isinstance(caught.value, internet.NotFound)


def test_password_is_not_in_the_representation():
    assert "s3cret-word" not in repr(Proxy("proxy.example.com", 3128, "bob", "s3cret-word"))


def test_variables_of_the_machine_are_ignored(serve, monkeypatch):
    server = serve(ok(b"hello"))
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    assert fetch(server) == b"hello"


def test_certificate_check_has_no_switch():
    context = internet.tls_context()
    assert context.check_hostname and context.verify_mode.name == "CERT_REQUIRED"
