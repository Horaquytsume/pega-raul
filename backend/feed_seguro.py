"""Bounded, proxy-free feed retrieval pinned to a single validated public IP."""
from __future__ import annotations

import ipaddress
import queue
import re
import socket
import threading
import time
from urllib.parse import urlsplit

import urllib3
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util import Timeout

MAX_URL_LENGTH = 2048
MAX_FEEDS = 10
MAX_RESPONSE_BYTES = 1_048_576
MAX_LINE_BYTES = 4096
MAX_LINES = 5000
MAX_OUTPUT_URLS = 100
FETCH_TOTAL_SECONDS = 12.0
CONNECT_TIMEOUT_SECONDS = 4.0
READ_TIMEOUT_SECONDS = 3.0
MAX_LIMIT = 100
DNS_TIMEOUT_SECONDS = 2.0
_DNS_SLOTS = threading.BoundedSemaphore(4)
MIN_INTERVAL_SECONDS = 30
MAX_INTERVAL_SECONDS = 86400

_BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home", ".test", ".invalid", ".example", ".onion")
_NUMERIC_LABEL = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)", re.I)


def _is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    return bool(ip.is_global and not (ip.is_private or ip.is_reserved or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified))


def _valid_hostname(host: str) -> bool:
    host = host.rstrip(".").lower()
    if not host or "%" in host or host == "localhost" or any(host == s[1:] or host.endswith(s) for s in _BLOCKED_SUFFIXES):
        return False
    if _is_public_ip(host):
        return True
    # Reject all numeric/dotted legacy IPv4 spellings instead of letting resolvers reinterpret them.
    if all(_NUMERIC_LABEL.fullmatch(label) for label in host.split(".")):
        return False
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        return False
    labels = ascii_host.split(".")
    return len(ascii_host) <= 253 and len(labels) >= 2 and all(
        label and len(label) <= 63 and re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in labels
    )


def _parse_url(value: str):
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH or any(ord(c) < 0x21 or ord(c) == 0x7f for c in value):
        return None
    try:
        p = urlsplit(value)
        scheme = p.scheme.lower()
        if scheme not in ("http", "https") or not p.hostname or p.username is not None or p.password is not None:
            return None
        port = p.port if p.port is not None else (443 if scheme == "https" else 80)
        host = p.hostname
        if not 1 <= port <= 65535 or not _valid_hostname(host):
            return None
        try:
            ip_literal = ipaddress.ip_address(host)
            wire_host = ip_literal.compressed
            authority_host = f"[{wire_host}]" if ip_literal.version == 6 else wire_host
        except ValueError:
            wire_host = host.encode("idna").decode("ascii")
            authority_host = wire_host
        # Canonical, credential-free authority; reject backslash tricks.
        if "\\" in p.netloc or "@" in p.netloc:
            return None
        path = p.path or "/"
        if not path.startswith("/") or "\r" in path or "\n" in path:
            return None
        target = path + ("?" + p.query if p.query else "")
        if len(target) > MAX_URL_LENGTH:
            return None
        port_suffix = f":{p.port}" if p.port is not None else ""
        host_header = p.netloc if p.netloc.isascii() else authority_host + port_suffix
        return scheme, wire_host, port, target, host_header
    except (ValueError, UnicodeError):
        return None


def resolve_public_addresses(host: str, port: int, deadline: float | None = None) -> list[str]:
    """Resolve once with a bounded wait; reject the entire answer set if any address is non-public."""
    try:
        literal = ipaddress.ip_address(host)
        addresses = [literal.compressed]
    except ValueError:
        remaining = DNS_TIMEOUT_SECONDS if deadline is None else min(DNS_TIMEOUT_SECONDS, deadline - time.monotonic())
        if remaining <= 0 or not _DNS_SLOTS.acquire(timeout=remaining):
            return []
        result_queue: queue.Queue = queue.Queue(maxsize=1)
        def lookup():
            try:
                result_queue.put((True, socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)))
            except BaseException:
                try:
                    result_queue.put((False, None))
                except queue.Full:
                    pass
            finally:
                _DNS_SLOTS.release()
        threading.Thread(target=lookup, name="feed-dns", daemon=True).start()
        try:
            ok, infos = result_queue.get(timeout=remaining)
        except queue.Empty:
            return []
        if not ok:
            return []
        addresses = []
        for info in infos:
            try:
                family, socktype, _proto, _canon, sockaddr = info
                if family not in (socket.AF_INET, socket.AF_INET6) or socktype != socket.SOCK_STREAM:
                    return []
                address = ipaddress.ip_address(sockaddr[0].split("%", 1)[0]).compressed
            except (ValueError, IndexError, TypeError):
                return []
            addresses.append(address)
    if not addresses or any(not _is_public_ip(address) for address in addresses):
        return []
    return list(dict.fromkeys(addresses))


def _pinned_pool(scheme: str, host: str, port: int, address: str):
    """Construct urllib3 pool whose socket connects only to the already-validated IP."""
    address_ip = ipaddress.ip_address(address)
    sockaddr = (address_ip.compressed, port, 0, 0) if address_ip.version == 6 else (address_ip.compressed, port)

    family = socket.AF_INET6 if address_ip.version == 6 else socket.AF_INET
    def connect_pinned(timeout, socket_options):
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            for option in socket_options or ():
                sock.setsockopt(*option)
            sock.connect(sockaddr)
            return sock
        except BaseException:
            sock.close()
            raise

    class PinnedHTTPConnection(HTTPConnection):
        def _new_conn(self):
            return connect_pinned(self.timeout, self.socket_options)

    class PinnedHTTPSConnection(HTTPSConnection):
        def _new_conn(self):
            return connect_pinned(self.timeout, self.socket_options)

    if scheme == "https":
        class Pool(HTTPSConnectionPool):
            ConnectionCls = PinnedHTTPSConnection
        return Pool(host, port=port, maxsize=1, block=True, retries=False, timeout=Timeout(connect=CONNECT_TIMEOUT_SECONDS, read=READ_TIMEOUT_SECONDS), assert_hostname=host, server_hostname=host)
    class Pool(HTTPConnectionPool):
        ConnectionCls = PinnedHTTPConnection
    return Pool(host, port=port, maxsize=1, block=True, retries=False, timeout=Timeout(connect=CONNECT_TIMEOUT_SECONDS, read=READ_TIMEOUT_SECONDS))


def _set_read_timeout(response, seconds: float) -> bool:
    try:
        conn = getattr(response, "_connection", None)
        sock = getattr(conn, "sock", None) if conn is not None else None
        if sock is None:
            # urllib3/http.client can detach the connection while a close-delimited
            # response is still being read; the live socket remains on the file chain.
            fp = getattr(getattr(response, "_fp", None), "fp", None)
            raw = getattr(fp, "raw", None)
            sock = getattr(raw, "_sock", None)
        if sock is None:
            return False
        sock.settimeout(max(0.001, seconds))
        return True
    except (AttributeError, OSError, ValueError):
        return False


def _bounded_fetch(parts, address: str, deadline: float) -> bytes:
    scheme, host, port, target, host_header = parts
    pool = response = None
    try:
        pool = _pinned_pool(scheme, host, port, address)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return b""
        pool.timeout = Timeout(total=remaining, connect=min(CONNECT_TIMEOUT_SECONDS, remaining), read=min(READ_TIMEOUT_SECONDS, remaining))
        response = pool.urlopen(
            "GET", target, headers={"Host": host_header, "Accept-Encoding": "identity", "User-Agent": "PegaRaulFeed/1.0"},
            redirect=False, retries=False, preload_content=False, decode_content=False, release_conn=False,
            timeout=pool.timeout,
        )
        if response.status != 200:
            return b""
        encoding = response.headers.get("Content-Encoding", "").strip().lower()
        if encoding not in ("", "identity"):
            return b""
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            if not content_length.isdigit() or int(content_length) > MAX_RESPONSE_BYTES:
                return b""
        data = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not _set_read_timeout(response, min(READ_TIMEOUT_SECONDS, remaining)):
                return b""
            amount = min(8192, MAX_RESPONSE_BYTES + 1 - len(data))
            # read() may aggregate multiple underlying reads to fill `amount`, allowing
            # a drip-fed peer to exceed the refreshed per-read deadline. read1() makes
            # at most one underlying read; retain compatibility with older/fake responses.
            read_once = getattr(response, "read1", None)
            if callable(read_once):
                chunk = read_once(amount, decode_content=False)
            else:
                chunk = response.read(amount, decode_content=False, cache_content=False)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_RESPONSE_BYTES:
                return b""
        if time.monotonic() > deadline:
            return b""
        # urllib3/http.client may expose truncated chunk framing as exceptions; no partial data is accepted.
        return bytes(data)
    except Exception:
        return b""
    finally:
        if response is not None:
            try:
                response.close()
            except Exception:
                pass
            try:
                response.release_conn()
            except Exception:
                pass
        if pool is not None:
            try:
                pool.close()
            except Exception:
                pass


def fetch_feed(feed_url: str, limit: int = 20) -> list[str]:
    """Fetch safe feed data and return only individually validated public URLs."""
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_LIMIT:
        return []
    deadline = time.monotonic() + FETCH_TOTAL_SECONDS
    parts = _parse_url(feed_url)
    if parts is None:
        return []
    scheme, host, port, _target, _host_header = parts
    addresses = resolve_public_addresses(host, port, deadline)
    if not addresses or time.monotonic() >= deadline:
        return []
    # Use a single address from the same validated DNS answer. Never resolve in urllib3/socket again.
    body = _bounded_fetch(parts, addresses[0], deadline)
    if not body:
        return []
    lines = body.splitlines()
    if len(lines) > MAX_LINES or any(len(line) > MAX_LINE_BYTES for line in lines):
        return []
    out: list[str] = []
    checked_candidates = 0
    for raw in lines:
        if time.monotonic() >= deadline or checked_candidates >= MAX_OUTPUT_URLS:
            break
        line = raw.strip()
        if not line:
            continue
        if len(line) > MAX_URL_LENGTH:
            continue
        try:
            candidate = line.decode("utf-8", errors="strict")
        except UnicodeError:
            continue
        cparts = _parse_url(candidate)
        if cparts is None:
            continue
        checked_candidates += 1
        if not resolve_public_addresses(cparts[1], cparts[2], deadline):
            continue
        out.append(candidate)
        if len(out) >= min(limit, MAX_OUTPUT_URLS):
            break
    return out
