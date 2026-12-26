"""Outbound HTTP for scanners.

``fetch`` is for user-supplied targets. It resolves the name once, refuses any address that is
not public, and connects to that exact address, so a scan cannot be pointed at the local
network (SSRF) or redirected there by a second DNS answer. Every redirect is checked again.

``service_request`` is for the fixed third-party services named in the README.
"""

import http.client
import ipaddress
import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from time import monotonic
from urllib.parse import urljoin, urlsplit

USER_AGENT = "AI-CyberShield/2.0 (security scanner; student project)"
TIMEOUT = 8
MAX_BODY = 1024 * 1024


class FetchError(Exception):
    """A target could not be reached. The message is safe to show to the user."""


class BlockedTarget(FetchError):
    """The target resolves to a private, local or reserved address."""


@dataclass
class Response:
    url: str
    status: int
    headers: list
    body: bytes
    ip: str
    truncated: bool = False
    tls: dict | None = None
    redirects: list = field(default_factory=list)

    def header(self, name):
        values = [value for key, value in self.headers if key.lower() == name.lower()]
        return ", ".join(values) if values else None

    def header_list(self, name):
        return [value for key, value in self.headers if key.lower() == name.lower()]

    @property
    def text(self):
        return self.body.decode("utf-8", errors="replace")


def is_public_ip(address):
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is not None:
            return is_public_ip(str(embedded))
        if ip in ipaddress.ip_network("64:ff9b::/96"):
            return is_public_ip(str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)))
    return ip.is_global and not ip.is_multicast


def resolve_public(host, port, allow_private=False):
    try:
        answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as error:
        raise FetchError("The host name could not be resolved.") from error
    addresses = list(dict.fromkeys(answer[4][0].split("%")[0] for answer in answers))
    if not addresses:
        raise FetchError("The host name could not be resolved.")
    if not allow_private and not all(is_public_ip(address) for address in addresses):
        raise BlockedTarget("Private, local and reserved addresses cannot be scanned.")
    return addresses


def tls_details(sock):
    certificate = sock.getpeercert() or {}
    names = lambda key: {k: v for part in certificate.get(key, ()) for k, v in part}
    expires = certificate.get("notAfter")
    days = None
    if expires:
        ends = datetime.fromtimestamp(ssl.cert_time_to_seconds(expires), timezone.utc)
        days = (ends - datetime.now(timezone.utc)).days
    issuer = names("issuer")
    return {
        "version": sock.version(),
        "cipher": (sock.cipher() or ("unknown",))[0],
        "issuer": issuer.get("organizationName") or issuer.get("commonName") or "Unknown",
        "subject": names("subject").get("commonName") or "Unknown",
        "expires": expires,
        "days_left": days,
    }


def _connect(addresses, port, deadline):
    last_error = None
    for address in addresses[:3]:
        remaining = deadline - monotonic()
        if remaining <= 0:
            break
        try:
            return socket.create_connection((address, port), timeout=min(TIMEOUT, remaining)), address
        except OSError as error:
            last_error = error
    raise FetchError("The server did not accept a connection.") from last_error


def _request_once(url, method, headers, max_body, allow_private, deadline, ssl_context):
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise FetchError("The server redirected to an unsupported address.")
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError as error:
        raise FetchError("The address has an invalid port.") from error
    host = parts.hostname
    addresses = resolve_public(host, port, allow_private)
    sock, address = _connect(addresses, port, deadline)
    tls = None
    connection = http.client.HTTPConnection(host, port)
    try:
        if parts.scheme == "https":
            context = ssl_context or ssl.create_default_context()
            sock = context.wrap_socket(sock, server_hostname=host)
            tls = tls_details(sock)
        connection.sock = sock
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        default_port = 443 if parts.scheme == "https" else 80
        host_header = f"[{host}]" if ":" in host else host
        if port != default_port:
            host_header += f":{port}"
        connection.putrequest(method, _ascii(target), skip_host=True, skip_accept_encoding=True)
        for name, value in {
            "Host": host_header, "User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5",
            "Accept-Encoding": "identity", "Connection": "close", **headers,
        }.items():
            connection.putheader(name, value)
        connection.endheaders()
        reply = connection.getresponse()
        chunks, size = [], 0
        while size <= max_body:
            if monotonic() > deadline:
                raise FetchError("The server took too long to respond.")
            chunk = reply.read1(min(65536, max_body + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        body = b"".join(chunks)
        return Response(
            url=url, status=reply.status, headers=reply.getheaders(), body=body[:max_body],
            ip=address, truncated=len(body) > max_body, tls=tls,
        )
    except ssl.SSLCertVerificationError as error:
        raise FetchError(f"TLS certificate rejected: {error.verify_message}.") from error
    except ssl.SSLError as error:
        raise FetchError("A secure TLS connection could not be made.") from error
    except TimeoutError as error:
        raise FetchError("The server took too long to respond.") from error
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise FetchError("The server sent an invalid or incomplete response.") from error
    finally:
        connection.close()
        sock.close()


def _ascii(target):
    from urllib.parse import quote

    return quote(target, safe="/?#[]@!$&'()*+,;=:%~-._")


def fetch(url, method="GET", headers=None, max_body=MAX_BODY, max_redirects=4,
          allow_private=False, total_timeout=15, ssl_context=None):
    deadline = monotonic() + total_timeout
    redirects = []
    while True:
        response = _request_once(
            url, method, headers or {}, max_body, allow_private, deadline, ssl_context
        )
        location = response.header("Location")
        if response.status in {301, 302, 303, 307, 308} and location and max_redirects > 0:
            if len(redirects) >= max_redirects:
                raise FetchError("The server redirected too many times.")
            redirects.append({"url": url, "status": response.status})
            url = urljoin(url, location)
            continue
        response.redirects = redirects
        return response


def service_request(url, headers=None, payload=None, timeout=TIMEOUT, max_bytes=20 * 1024 * 1024):
    """Call a fixed third-party service. Returns (status, bytes); raises FetchError."""
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT})
    if data is not None:
        request.add_header("Content-Type", "application/json")
    for name, value in (headers or {}).items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            body = reply.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise FetchError("The service sent more data than expected.")
            return reply.status, body
    except urllib.error.HTTPError as error:
        return error.code, b""
    except (OSError, http.client.HTTPException) as error:
        raise FetchError("The service could not be reached.") from error


def service_json(url, **options):
    status, body = service_request(url, **options)
    if status != 200:
        return status, None
    try:
        return status, json.loads(body)
    except ValueError as error:
        raise FetchError("The service sent an unreadable response.") from error
