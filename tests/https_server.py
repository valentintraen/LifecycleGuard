"""Local HTTPS server and HTTP proxy, whose behavior is chosen by the test."""

import contextlib
import datetime
import ipaddress
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def write_certificate(path, name, days=1):
    """Self-signed certificate, with its key, for a host name or an IP address."""
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, path.name)])
    try:
        alternative = x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        alternative = x509.DNSName(name)
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([alternative]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM) + private)
    return path


def read_head(connection):
    head = b""
    while b"\r\n\r\n" not in head:
        part = connection.recv(4096)
        if not part:
            break
        head += part
    return head.decode("latin-1")


class Server:
    """Accepts connections until it is closed. `requests` keeps what was received."""

    def __init__(self):
        self.requests = []
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._run, args=(client,), daemon=True).start()

    def _run(self, client):
        with contextlib.suppress(OSError), client:
            self.handle(client)

    def close(self):
        with contextlib.suppress(OSError):
            self.listener.shutdown(socket.SHUT_RDWR)
        self.listener.close()


class HTTPSServer(Server):
    """`reply` is a list of bytes to send; a number is a pause, in seconds."""

    def __init__(self, certificate, reply):
        self.reply = reply
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(certificate)
        super().__init__()

    def handle(self, client):
        with self.context.wrap_socket(client, server_side=True) as secure:
            self.requests.append(read_head(secure))
            for part in self.reply:
                if isinstance(part, bytes):
                    secure.sendall(part)
                else:
                    threading.Event().wait(part)


class Proxy(Server):
    """Sends every tunnel to one port, whatever the requested name. `status` refuses them."""

    def __init__(self, target_port, status=""):
        self.target_port, self.status = target_port, status
        super().__init__()

    def handle(self, client):
        self.requests.append(read_head(client))
        if self.status:
            client.sendall(f"HTTP/1.1 {self.status}\r\n\r\n".encode())
            return
        with socket.socket() as target:
            target.connect(("127.0.0.1", self.target_port))
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            other = threading.Thread(target=self._copy, args=(target, client), daemon=True)
            other.start()
            self._copy(client, target)
            other.join(5)

    @staticmethod
    def _copy(source, target):
        with contextlib.suppress(OSError):
            while data := source.recv(65536):
                target.sendall(data)
            target.shutdown(socket.SHUT_WR)
