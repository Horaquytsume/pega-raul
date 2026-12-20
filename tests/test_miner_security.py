"""Offline-only regression tests for pinned, bounded feed retrieval."""
from __future__ import annotations

import os
import socket
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import feed_seguro as fs
import agente_mineracao as miner

PUBLIC4 = "93.184.216.34"
PUBLIC6 = "2606:4700:4700::1111"


def dns_info(ip, family=None):
    family = family or (socket.AF_INET6 if ":" in ip else socket.AF_INET)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443))


class FakeSock:
    def __init__(self):
        self.timeout = None
        self.destination = None
        self.closed = False
        self.options = []
    def settimeout(self, value): self.timeout = value
    def setsockopt(self, *args): self.options.append(args)
    def connect(self, addr): self.destination = addr
    def close(self): self.closed = True


class FakeResponse:
    def __init__(self, body=b"", status=200, headers=None, error=None):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.error = error
        self.closed = False
        self.released = False
        self._connection = type("Conn", (), {"sock": FakeSock()})()
        self.read1_calls = 0
    def read1(self, amount, **kwargs):
        self.read1_calls += 1
        return self.read(amount, **kwargs)
    def read(self, amount, **kwargs):
        if self.error:
            raise self.error
        if not self.body:
            return b""
        out, self.body = self.body[:amount], self.body[amount:]
        return out
    def close(self): self.closed = True
    def release_conn(self): self.released = True


class FakePool:
    def __init__(self, response, on_request=None):
        self.response, self.on_request = response, on_request
        self.closed = False
    def urlopen(self, *args, **kwargs):
        if self.on_request:
            self.on_request(args, kwargs)
        return self.response
    def close(self): self.closed = True


def patch_dns(monkeypatch, records=None):
    records = records or [dns_info(PUBLIC4)]
    calls = []
    def getaddrinfo(*args, **kwargs):
        calls.append((args, kwargs))
        return records
    monkeypatch.setattr(fs.socket, "getaddrinfo", getaddrinfo)
    return calls


def fetch_with(monkeypatch, response, records=None, url="https://feed.example.org/list"):
    calls = patch_dns(monkeypatch, records)
    pools = []
    def make_pool(scheme, host, port, address):
        pool = FakePool(response)
        pools.append((scheme, host, port, address, pool))
        return pool
    monkeypatch.setattr(fs, "_pinned_pool", make_pool)
    result = fs.fetch_feed(url)
    return result, calls, pools


def test_pinning_prevents_dns_rebinding_and_never_resolves_again(monkeypatch):
    calls = []
    answers = iter(([dns_info(PUBLIC4)], [dns_info("127.0.0.1")]))
    def getaddrinfo(*args, **kwargs):
        calls.append((args, kwargs))
        return next(answers)
    monkeypatch.setattr(fs.socket, "getaddrinfo", getaddrinfo)
    response = FakeResponse(b"http://93.184.216.34/a\n")
    pools = []
    monkeypatch.setattr(fs, "_pinned_pool", lambda scheme, host, port, ip: pools.append(ip) or FakePool(response))
    assert fs.fetch_feed("https://feed.example.org/list") == ["http://93.184.216.34/a"]
    assert len(calls) == 1
    assert pools == [PUBLIC4]


def test_dns_all_answers_checked_for_mixed_ipv4_ipv6_and_private_metadata(monkeypatch):
    calls = patch_dns(monkeypatch, [dns_info(PUBLIC4), dns_info(PUBLIC6)])
    pools = []
    monkeypatch.setattr(fs, "_pinned_pool", lambda *args: pools.append(args) or FakePool(FakeResponse(b"")))
    assert fs.fetch_feed("https://feed.example.org/list") == []
    assert len(calls) == 1 and pools
    calls = patch_dns(monkeypatch, [dns_info(PUBLIC4), dns_info("169.254.169.254")])
    pools.clear()
    assert fs.fetch_feed("https://feed.example.org/list") == []
    assert not pools


def test_public_ip_literals_ipv6_and_private_literal_rejection(monkeypatch):
    response = FakeResponse(b"http://[2606:4700:4700::1111]/ok\n")
    calls = patch_dns(monkeypatch)
    pools = []
    monkeypatch.setattr(fs, "_pinned_pool", lambda *args: pools.append(args) or FakePool(response))
    assert fs.fetch_feed("https://[2606:4700:4700::1111]/feed") == ["http://[2606:4700:4700::1111]/ok"]
    assert not calls  # Literal IPs need no resolver call.
    for bad in ("http://127.1/feed", "http://0177.0.0.1/feed", "http://0x7f.0.0.1/feed", "http://[::1]/feed", "http://[fe80::1%25eth0]/feed"):
        assert fs.fetch_feed(bad) == []


def test_proxy_environment_is_ignored_and_request_is_direct(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:3128")
    response = FakeResponse(b"http://93.184.216.34/x\n")
    seen = {}
    def create(scheme, host, port, address):
        pool = FakePool(response, lambda a, kw: seen.update(args=a, kwargs=kw))
        return pool
    patch_dns(monkeypatch)
    monkeypatch.setattr(fs, "_pinned_pool", create)
    assert fs.fetch_feed("https://feed.example.org/path?q=private") == ["http://93.184.216.34/x"]
    assert seen["kwargs"]["redirect"] is False
    assert seen["kwargs"]["headers"]["Accept-Encoding"] == "identity"
    assert seen["kwargs"]["headers"]["Host"] == "feed.example.org"
    timeout = seen["kwargs"]["timeout"]
    assert timeout.total <= fs.FETCH_TOTAL_SECONDS
    assert timeout.connect_timeout <= fs.CONNECT_TIMEOUT_SECONDS
    assert timeout.read_timeout <= fs.READ_TIMEOUT_SECONDS
    assert "proxy" not in seen["kwargs"]


def test_no_credentials_redirects_or_invalid_feed_urls(monkeypatch):
    patch_dns(monkeypatch)
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(FakeResponse(status=302)))
    assert fs.fetch_feed("https://user:password@feed.example.org/secret") == []
    assert fs.fetch_feed("ftp://feed.example.org/file") == []
    assert fs.fetch_feed("http://localhost/") == []
    assert fs.fetch_feed("http://127.0.0.1/") == []
    assert fs.fetch_feed("https://feed.example.org/" + "x" * fs.MAX_URL_LENGTH) == []
    r = FakeResponse(status=302)
    assert fetch_with(monkeypatch, r)[0] == []
    assert r.closed and r.released


def test_tls_hostname_sni_verification_and_pinned_socket(monkeypatch):
    pool = fs._pinned_pool("https", "feed.example.org", 443, PUBLIC4)
    assert pool.host == "feed.example.org"
    assert pool.assert_hostname == "feed.example.org"
    assert pool.conn_kw["server_hostname"] == "feed.example.org"
    created = []
    sock = FakeSock()
    monkeypatch.setattr(fs.socket, "socket", lambda *a: created.append(a) or sock)
    seen = {}
    class Wrapped:
        socket = sock
        is_verified = True
    def wrap(**kwargs):
        seen.update(kwargs)
        return Wrapped()
    monkeypatch.setattr("urllib3.connection._ssl_wrap_socket_and_match_hostname", wrap)
    conn = pool.ConnectionCls("feed.example.org", 443, timeout=2, server_hostname="feed.example.org", assert_hostname="feed.example.org")
    conn.connect()
    assert sock.destination == (PUBLIC4, 443)
    assert seen["server_hostname"] == "feed.example.org"
    assert seen["assert_hostname"] == "feed.example.org"


def test_reject_compression_oversized_truncated_and_deadline(monkeypatch):
    for headers, body, error in [
        ({"Content-Encoding": "gzip"}, b"x", None),
        ({"Content-Length": str(fs.MAX_RESPONSE_BYTES + 1)}, b"x", None),
        ({}, b"", OSError("SECRET truncated body")),
    ]:
        response = FakeResponse(body, headers=headers, error=error)
        result, _, _ = fetch_with(monkeypatch, response)
        assert result == []
        assert response.closed and response.released
    parts = fs._parse_url("https://feed.example.org/x")
    response = FakeResponse(b"x" * (fs.MAX_RESPONSE_BYTES + 1))
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(response))
    assert fs._bounded_fetch(parts, PUBLIC4, time.monotonic() + 10) == b""
    assert response.closed and response.released
    response = FakeResponse(b"ok")
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(response))
    parts = fs._parse_url("https://feed.example.org/x")
    assert fs._bounded_fetch(parts, PUBLIC4, time.monotonic() - 1) == b""



def test_explicit_zero_port_is_rejected():
    assert fs._parse_url("http://feed.example.org:0/list") is None
    assert fs._parse_url("https://feed.example.org:0/list") is None


def test_read1_and_detached_connection_socket_fallback(monkeypatch):
    response = FakeResponse(b"close-delimited body")
    sock = FakeSock()
    response._connection.sock = None
    response._fp = type("FP", (), {
        "fp": type("Buffered", (), {
            "raw": type("Raw", (), {"_sock": sock})()
        })()
    })()
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(response))
    parts = fs._parse_url("http://feed.example.org/list")
    result = fs._bounded_fetch(parts, PUBLIC4, time.monotonic() + 2)
    assert result == b"close-delimited body"
    assert response.read1_calls >= 1
    assert sock.timeout is not None
    assert response.closed and response.released

def test_candidate_url_validation_and_output_resource_bounds(monkeypatch):
    body = ("http://127.0.0.1/a\nhttp://169.254.169.254/latest\n"
            "http://user:pw@93.184.216.34/a\nftp://93.184.216.34/a\n"
            "http://0177.0.0.1/a\nhttp://93.184.216.34/good\n").encode()
    response = FakeResponse(body)
    patch_dns(monkeypatch)
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(response))
    assert fs.fetch_feed("https://feed.example.org/list") == ["http://93.184.216.34/good"]

    assert fs.fetch_feed("https://feed.example.org/list", 0) == []
    assert fs.fetch_feed("https://feed.example.org/list", fs.MAX_LIMIT + 1) == []
    assert fs.fetch_feed("https://feed.example.org/list", True) == []
    too_many = FakeResponse(b"\n".join([b"http://93.184.216.34/x"] * (fs.MAX_LINES + 1)))
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(too_many))
    assert fs.fetch_feed("https://feed.example.org/list") == []
    too_long = FakeResponse(b"x" * (fs.MAX_LINE_BYTES + 1))
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(too_long))
    assert fs.fetch_feed("https://feed.example.org/list") == []
    many_urls = FakeResponse(b"\n".join([b"http://93.184.216.34/x"] * (fs.MAX_OUTPUT_URLS + 5)))
    monkeypatch.setattr(fs, "_pinned_pool", lambda *a: FakePool(many_urls))
    assert len(fs.fetch_feed("https://feed.example.org/list", fs.MAX_LIMIT)) == fs.MAX_OUTPUT_URLS


def test_cli_bounds_feed_count_and_sanitized_failure_logs(monkeypatch, capsys):
    assert miner.executar_rodada(0) == 0
    monkeypatch.setenv("MINER_FEEDS", ",".join(["https://a.example/x"] * (fs.MAX_FEEDS + 1)))
    assert miner.executar_rodada(1) == 0
    for args in (("--interval", "1"), ("--interval", "999999"), ("--limit", "0"), ("--limit", "101")):
        monkeypatch.setattr(sys, "argv", ["miner", *args])
        with pytest.raises(SystemExit):
            miner.main()
    secret = "https://feed.example.org/?token=highly-secret"
    monkeypatch.setattr(miner, "fetch_feed", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(secret)))
    assert miner.coletar_urls_feed(secret) == []
    assert "highly-secret" not in capsys.readouterr().out
