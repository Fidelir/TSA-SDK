"""HTTP transport and network policy (docs/sdk-contract.md §4, §5)."""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from .config import USER_AGENT


class TransportError(Exception):
    """Raised by a transport for any non-200 response, redirect, timeout, or oversized body."""


@dataclass(frozen=True)
class HttpRequest:
    method: str
    url: str
    body: bytes | None
    content_type: str | None
    max_bytes: int
    timeout: float
    # Addresses validated by the network policy for certificate-embedded URLs. When set, the built-in
    # transport connects to one of these addresses (TLS SNI and Host stay the URL host), so the DNS
    # answer checked by the policy is the answer used for the connection (no rebinding window).
    pinned_addresses: tuple[str, ...] | None = None


Transport = Callable[[HttpRequest], bytes]

_BLOCKED_V4 = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
)]
_BLOCKED_V6 = [ipaddress.ip_network(n) for n in ("::/128", "::1/128", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]
_V4_MAPPED = ipaddress.ip_network("::ffff:0:0/96")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect blocked ({code} -> {newurl})", headers, fp)


def _pinned_transport(req: HttpRequest) -> bytes:
    """Built-in transport for policy-validated URLs: dials the validated addresses directly."""
    parts = urlsplit(req.url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    headers = {"User-Agent": USER_AGENT}
    if req.content_type:
        headers["Content-Type"] = req.content_type
    last_exc: Exception | None = None
    for addr in req.pinned_addresses or ():
        conn_cls = http.client.HTTPSConnection if parts.scheme.lower() == "https" else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=req.timeout)

        def connect(conn=conn, addr=addr):
            raw = socket.create_connection((addr, conn.port), conn.timeout)
            if isinstance(conn, http.client.HTTPSConnection):
                raw = conn._context.wrap_socket(raw, server_hostname=conn.host)
            conn.sock = raw

        conn.connect = connect  # type: ignore[method-assign]
        try:
            conn.request(req.method, target, body=req.body, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                raise TransportError(f"{req.method} {req.url} returned HTTP {resp.status}")
            data = resp.read(req.max_bytes + 1)
        except TransportError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            last_exc = exc
            continue
        finally:
            conn.close()
        if len(data) > req.max_bytes:
            raise TransportError(f"{req.method} {req.url} response exceeded {req.max_bytes} byte limit")
        return data
    raise TransportError(f"{req.method} {req.url} failed: {last_exc}")


def default_transport(req: HttpRequest) -> bytes:
    """Built-in transport: no redirects, no environment proxies, bounded body."""
    if req.pinned_addresses:
        return _pinned_transport(req)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    headers = {"User-Agent": USER_AGENT}
    if req.content_type:
        headers["Content-Type"] = req.content_type
    request = urllib.request.Request(req.url, data=req.body, method=req.method, headers=headers)
    try:
        with opener.open(request, timeout=req.timeout) as resp:
            if resp.status != 200:
                raise TransportError(f"{req.method} {req.url} returned HTTP {resp.status}")
            data = resp.read(req.max_bytes + 1)
    except TransportError:
        raise
    except urllib.error.HTTPError as exc:
        raise TransportError(f"{req.method} {req.url} failed: HTTP {exc.code} {exc.reason}") from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise TransportError(f"{req.method} {req.url} failed: {exc}") from exc
    if len(data) > req.max_bytes:
        raise TransportError(f"{req.method} {req.url} response exceeded {req.max_bytes} byte limit")
    return data


def fetch(transport: Transport | None, method: str, url: str, max_bytes: int, timeout: float,
          body: bytes | None = None, content_type: str | None = None,
          pinned_addresses: tuple[str, ...] | None = None) -> bytes:
    """Run one request through the configured transport and normalize every failure to TransportError."""
    t = transport or default_transport
    try:
        data = t(HttpRequest(method, url, body, content_type, max_bytes, timeout, pinned_addresses))
    except TransportError:
        raise
    except Exception as exc:
        raise TransportError(f"{method} {url} failed: {exc}") from exc
    if not isinstance(data, (bytes, bytearray)):
        raise TransportError(f"{method} {url} failed: transport returned {type(data).__name__}")
    if len(data) > max_bytes:
        raise TransportError(f"{method} {url} response exceeded {max_bytes} byte limit")
    return bytes(data)


def is_http_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.hostname)


def _blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _V4_MAPPED:
            return _blocked_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        return any(ip in n for n in _BLOCKED_V6)
    return any(ip in n for n in _BLOCKED_V4)


def url_policy_check(url: str, allow_http: bool, allow_private_network: bool) -> tuple[str | None, tuple[str, ...] | None]:
    """Return (block reason, validated addresses) for a certificate-embedded URL.

    The addresses are the DNS answers that passed the policy; the built-in transport dials them
    directly (see HttpRequest.pinned_addresses). With allow_private_network the policy is waived
    and no addresses are pinned. DNS failure raises TransportError.
    """
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = parts.hostname
        port = parts.port
    except ValueError:
        return "unsupported URL scheme", None
    if scheme not in ("http", "https") or not host:
        return "unsupported URL scheme", None
    if scheme == "http" and not allow_http:
        return "plain HTTP not allowed", None
    if allow_private_network:
        return None, None
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port or (443 if scheme == "https" else 80), proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise TransportError(f"cannot resolve host {host}: {exc}") from exc
        addrs = [ipaddress.ip_address(info[4][0].split("%", 1)[0]) for info in infos]
    for ip in addrs:
        if _blocked_ip(ip):
            return f"non-public address {ip}", None
    return None, tuple(str(ip) for ip in addrs)


def url_policy_violation(url: str, allow_http: bool, allow_private_network: bool) -> str | None:
    """Return the reason a certificate-embedded URL is blocked, or None. DNS failure raises TransportError."""
    return url_policy_check(url, allow_http, allow_private_network)[0]
