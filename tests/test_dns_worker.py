"""Offline-only regression tests for pinned, bounded feed retrieval."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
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


def install_worker(monkeypatch, tmp_path, output=b"{\"addresses\":[\"93.184.216.34\"]}", delay=0, exit_code=0, record_to=None):
    """Install a tiny, deterministic offline child in place of the production worker."""
    path = tmp_path / "offline_dns_worker.py"
    source = ["import json, sys, time", "request = json.loads(sys.stdin.buffer.read(1024))"]
    if record_to is not None:
        source.append(f"open({str(record_to)!r}, 'a', encoding='utf-8').write(json.dumps(request) + '\\n')")
    if delay:
        source.append(f"time.sleep({delay!r})")
    if output:
        source.append(f"sys.stdout.buffer.write({output!r})")
        source.append("sys.stdout.buffer.flush()")
    source.append(f"raise SystemExit({exit_code})")
    path.write_text("\n".join(source), encoding="utf-8")
    monkeypatch.setattr(fs, "_DNS_WORKER_PATH", str(path))
    return path


def patch_dns(monkeypatch, records=None, tmp_path=None):
    records = [dns_info(PUBLIC4)] if records is None else records
    if tmp_path is None:
        raise AssertionError("tests resolving hostnames must inject a worker using tmp_path")
    addresses = [record[4][0].split("%", 1)[0] for record in records]
    payload = json.dumps({"addresses": addresses}, separators=(",", ":")).encode("ascii")
    calls_file = tmp_path / "worker-requests.jsonl"
    calls_file.unlink(missing_ok=True)
    install_worker(monkeypatch, tmp_path, payload, record_to=calls_file)
    return calls_file


def install_production_dns_worker(monkeypatch, tmp_path, mode, addresses=()):
    """Run the real backend worker with only getaddrinfo replaced in its child."""
    path = tmp_path / "wrapped_production_dns_worker.py"
    worker = ROOT / "backend" / "dns_worker.py"
    source = [
        "import runpy, socket, threading",
        f"worker = {str(worker)!r}",
    ]
    if mode == "hang":
        source.extend([
            "def injected_getaddrinfo(*args, **kwargs):",
            "    threading.Event().wait()",
        ])
    else:
        source.extend([
            f"addresses = {tuple(addresses)!r}",
            "def injected_getaddrinfo(host, port, **kwargs):",
            "    return [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', (ip, port, 0, 0) if ':' in ip else (ip, port)) for ip in addresses]",
        ])
    source.extend([
        "socket.getaddrinfo = injected_getaddrinfo",
        "runpy.run_path(worker, run_name='__main__')",
    ])
    path.write_text("\n".join(source), encoding="utf-8")
    monkeypatch.setattr(fs, "_DNS_WORKER_PATH", str(path))
    return path


def test_production_dns_worker_hang_timeout_reaps_and_reuses_capacity(monkeypatch, tmp_path):
    install_production_dns_worker(monkeypatch, tmp_path, "hang")
    monkeypatch.setattr(fs, "DNS_TIMEOUT_SECONDS", 0.12)
    original_popen = subprocess.Popen
    started = []
    def capture(*args, **kwargs):
        proc = original_popen(*args, **kwargs)
        started.append(proc)
        return proc
    monkeypatch.setattr(fs.subprocess, "Popen", capture)

    for _ in range(6):
        before = time.monotonic()
        assert fs.resolve_public_addresses("feed.example.org", 443) == []
        assert time.monotonic() - before < 1.0
        assert started[-1].poll() is not None  # timeout path killed and reaped child
    assert len(started) == 6
    assert all(proc.poll() is not None for proc in started)

    # A subsequent production-worker success proves timed-out children released slots.
    install_production_dns_worker(monkeypatch, tmp_path, "answers", [PUBLIC4])
    assert fs.resolve_public_addresses("feed.example.org", 443) == [PUBLIC4]
    assert len(started) == 7 and all(proc.poll() is not None for proc in started)


def test_production_dns_worker_rejects_mixed_records_and_accepts_public(monkeypatch, tmp_path):
    install_production_dns_worker(monkeypatch, tmp_path, "answers", [PUBLIC4, "169.254.169.254"])
    assert fs.resolve_public_addresses("feed.example.org", 443) == []

    install_production_dns_worker(monkeypatch, tmp_path, "answers", [PUBLIC4, PUBLIC6])
    assert fs.resolve_public_addresses("feed.example.org", 443) == [PUBLIC4, PUBLIC6]


def test_hung_dns_worker_is_killed_reaped_and_slots_reusable(monkeypatch, tmp_path):
    install_worker(monkeypatch, tmp_path, output=b"", delay=30)
    monkeypatch.setattr(fs, "DNS_TIMEOUT_SECONDS", 0.12)
    original_popen = subprocess.Popen
    started = []
    def capture(*args, **kwargs):
        proc = original_popen(*args, **kwargs)
        started.append(proc)
        return proc
    monkeypatch.setattr(fs.subprocess, "Popen", capture)
    assert fs.resolve_public_addresses("feed.example.org", 443) == []
    assert len(started) == 1
    assert started[0].poll() is not None  # kill() was followed by wait()
    assert started[0].returncode < 0

    # Repeated failures must not permanently consume any of the four slots.
    for _ in range(6):
        assert fs.resolve_public_addresses("feed.example.org", 443) == []
    assert len(started) == 7
    assert all(proc.poll() is not None for proc in started)
    install_worker(monkeypatch, tmp_path)
    assert fs.resolve_public_addresses("feed.example.org", 443) == [PUBLIC4]


def test_dns_worker_concurrency_is_capped_at_four(monkeypatch, tmp_path):
    install_worker(monkeypatch, tmp_path, delay=0.3)
    monkeypatch.setattr(fs, "DNS_TIMEOUT_SECONDS", 2.0)
    original_popen = subprocess.Popen
    lock = threading.Lock()
    started = []
    peak = [0]
    def tracked(*args, **kwargs):
        with lock:
            proc = original_popen(*args, **kwargs)
            started.append(proc)
            live = sum(p.poll() is None for p in started)
            peak[0] = max(peak[0], live)
            return proc
    monkeypatch.setattr(fs.subprocess, "Popen", tracked)
    with ThreadPoolExecutor(max_workers=12) as executor:
        results = list(executor.map(lambda _: fs.resolve_public_addresses("feed.example.org", 443), range(12)))
    assert results == [[PUBLIC4]] * 12
    assert peak[0] == 4
    assert all(proc.poll() is not None for proc in started)


def test_dns_output_is_bounded_and_strictly_validated(monkeypatch, tmp_path):
    payloads = [
        b"",
        b"not-json",
        b'{"addresses":[]}',
        json.dumps({"addresses": [PUBLIC4] * (fs.MAX_DNS_ADDRESSES + 1)}).encode(),
        b'{"addresses":["93.184.216.34","not-an-ip"]}',
        json.dumps({"addresses": [PUBLIC4]}).encode() + b" " * (fs.MAX_DNS_OUTPUT_BYTES + 1),
    ]
    for payload in payloads:
        install_worker(monkeypatch, tmp_path, output=payload)
        assert fs.resolve_public_addresses("feed.example.org", 443) == []


def test_dns_process_launch_failure_does_not_leak_slot(monkeypatch, tmp_path):
    install_worker(monkeypatch, tmp_path)
    def fail(*args, **kwargs):
        raise OSError("private host detail")
    with monkeypatch.context() as context:
        context.setattr(fs.subprocess, "Popen", fail)
        assert fs.resolve_public_addresses("feed.example.org", 443) == []
    assert fs.resolve_public_addresses("feed.example.org", 443) == [PUBLIC4]


def test_dns_worker_arguments_and_logging_do_not_include_request_host(monkeypatch, tmp_path):
    install_worker(monkeypatch, tmp_path)
    original_popen = subprocess.Popen
    observed = {}
    def inspect(*args, **kwargs):
        observed["args"] = args[0]
        observed["kwargs"] = kwargs
        return original_popen(*args, **kwargs)
    monkeypatch.setattr(fs.subprocess, "Popen", inspect)
    secret_host = "feed-secret.example.org"
    assert fs.resolve_public_addresses(secret_host, 443) == [PUBLIC4]
    argv = observed["args"]
    assert len(argv) == 2 and secret_host not in " ".join(argv)
    assert observed["kwargs"]["stderr"] == subprocess.DEVNULL
    assert observed["kwargs"]["close_fds"] is True
    assert "PYTHONPATH" not in observed["kwargs"]["env"]

