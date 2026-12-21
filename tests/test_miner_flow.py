"""End-to-end miner flow using only synthetic data and mocked sockets."""
from __future__ import annotations
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import database
import feed_seguro as fs
import agente_mineracao as miner

PUBLIC_IP = "93.184.216.34"


class FakeSocket:
    def settimeout(self, _value):
        pass


class FakeResponse:
    def __init__(self, body=b"", status=200):
        self.body = body
        self.status = status
        self.headers = {}
        self.closed = False
        self.released = False
        self._connection = type("Connection", (), {"sock": FakeSocket()})()

    def read1(self, amount, **_kwargs):
        out, self.body = self.body[:amount], self.body[amount:]
        return out

    def read(self, amount, **kwargs):
        return self.read1(amount, **kwargs)

    def close(self):
        self.closed = True

    def release_conn(self):
        self.released = True


class FakePool:
    def __init__(self, response, requested):
        self.response = response
        self.requested = requested

    def urlopen(self, method, target, **kwargs):
        self.requested.append((method, target, kwargs))
        return self.response

    def close(self):
        pass


def configure_offline_feed(monkeypatch, response):
    requests = []
    monkeypatch.setattr(fs, "resolve_public_addresses", lambda *_a, **_kw: [PUBLIC_IP])
    monkeypatch.setattr(fs, "_pinned_pool", lambda *_a: FakePool(response, requests))
    return requests


def test_synthetic_feed_is_parsed_saved_once_and_never_fetched(monkeypatch, tmp_path, capsys):
    db_path = tmp_path / "miner.sqlite3"
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(db_path))
    database.init_db(str(db_path))
    monkeypatch.setenv("MINER_FEEDS", "https://feed.synthetic.org/list")
    candidate = "https://collected.synthetic.org/path?token=SYNTHETIC_SECRET"
    response = FakeResponse((candidate + "\n" + candidate + "\n").encode())
    requests = configure_offline_feed(monkeypatch, response)

    assert miner.executar_rodada(5) == 1
    assert len(requests) == 1
    assert requests[0][0:2] == ("GET", "/list")
    conn = database.get_connection(str(db_path))
    try:
        rows = conn.execute("SELECT alvo FROM analises").fetchall()
    finally:
        conn.close()
    assert [row["alvo"] for row in rows] == [candidate]
    assert "SYNTHETIC_SECRET" not in capsys.readouterr().out
    assert response.closed and response.released


def test_feed_failure_is_observable_sanitized_and_not_reported_as_empty_success(monkeypatch, capsys):
    secret = "SYNTHETIC_FEED_TOKEN"
    monkeypatch.setenv("MINER_FEEDS", f"https://feed.synthetic.org/list?token={secret}")
    response = FakeResponse(b"private response is not logged", status=503)
    configure_offline_feed(monkeypatch, response)

    with pytest.raises(miner.MinerRunError):
        miner.executar_rodada(5)
    output = capsys.readouterr().out
    assert "falharam" in output
    assert "Feed indisponível ou inválido" in output
    assert secret not in output
    assert "private response" not in output
    assert response.closed and response.released


def test_operational_runner_rejects_http_but_generic_fetch_keeps_http_support(monkeypatch):
    monkeypatch.setenv("MINER_FEEDS", "http://93.184.216.34/feed")
    requests = configure_offline_feed(monkeypatch, FakeResponse(b"https://collected.synthetic.org/a\n"))
    with pytest.raises(miner.MinerRunError):
        miner.executar_rodada(5)
    assert requests == []

    # Generic feed retrieval stays usable for controlled HTTP test transports.
    assert fs.fetch_feed("http://93.184.216.34/feed", strict=True) == [
        "https://collected.synthetic.org/a"
    ]
    assert len(requests) == 1


def test_strict_fetch_distinguishes_empty_source_from_success(monkeypatch):
    configure_offline_feed(monkeypatch, FakeResponse(b""))
    with pytest.raises(fs.FeedFetchError):
        fs.fetch_feed("https://feed.synthetic.org/list", strict=True)
    assert fs.fetch_feed("https://feed.synthetic.org/list") == []
