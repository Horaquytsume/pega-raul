"""Database initialization at miner CLI startup; all storage is synthetic."""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import agente_mineracao as miner
import database


def test_cli_initializes_new_synthetic_database_once_before_rounds(monkeypatch, tmp_path):
    db_path = tmp_path / "fresh-miner.sqlite3"
    monkeypatch.setattr(database, "DEFAULT_DB_PATH", str(db_path))
    monkeypatch.setattr(sys, "argv", ["miner", "--interval", "30"])

    init_calls = []
    real_init_db = miner.init_db

    def tracked_init_db():
        init_calls.append(True)
        real_init_db()

    rounds = []

    def stop_after_second_round(**_kwargs):
        # The schema must be available before any mining round can start.
        with sqlite3.connect(db_path) as conn:
            assert conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analises'"
            ).fetchone() is not None
        rounds.append(True)
        if len(rounds) == 2:
            raise KeyboardInterrupt
        return 0

    monkeypatch.setattr(miner, "init_db", tracked_init_db)
    monkeypatch.setattr(miner, "executar_rodada", stop_after_second_round)
    monkeypatch.setattr(miner.time, "sleep", lambda _seconds: None)

    with pytest.raises(KeyboardInterrupt):
        miner.main()

    assert init_calls == [True]
    assert len(rounds) == 2
    with sqlite3.connect(db_path) as conn:
        assert conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analises'"
        ).fetchone() is not None


def test_cli_sanitizes_initialization_failure_and_stops_before_loop(monkeypatch, capsys):
    secret = "/private/path/DB_SECRET.sqlite3"
    monkeypatch.setattr(sys, "argv", ["miner", "--interval", "30"])
    monkeypatch.setattr(
        miner, "init_db", lambda: (_ for _ in ()).throw(RuntimeError(secret))
    )
    rounds = []
    sleeps = []
    monkeypatch.setattr(miner, "executar_rodada", lambda **_kwargs: rounds.append(True))
    monkeypatch.setattr(miner.time, "sleep", lambda seconds: sleeps.append(seconds))

    assert miner.main() == 1

    output = capsys.readouterr().out
    assert "Falha ao inicializar banco" in output
    assert "detalhes omitidos" in output
    assert secret not in output
    assert rounds == []
    assert sleeps == []
