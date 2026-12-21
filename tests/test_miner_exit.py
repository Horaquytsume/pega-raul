"""Exit status and failure semantics for miner runs; no network access."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
import agente_mineracao as miner
from feed_seguro import FeedFetchError


def test_total_feed_failure_signals_error_without_leaking_details(monkeypatch, capsys):
    secret = "FEED_TOKEN_DO_NOT_LOG"
    monkeypatch.setenv("MINER_FEEDS", "https://93.184.216.34/list?token=" + secret)
    monkeypatch.setattr(miner, "coletar_urls_feed", lambda *a, **k: (_ for _ in ()).throw(FeedFetchError()))

    with pytest.raises(miner.MinerRunError):
        miner.executar_rodada(5)
    output = capsys.readouterr().out
    assert "Feed indisponível ou inválido" in output
    assert secret not in output


def test_partial_feed_failure_signals_error_and_does_not_claim_success(monkeypatch, capsys):
    monkeypatch.setenv("MINER_FEEDS", "https://93.184.216.34/ok,https://93.184.216.35/bad")
    monkeypatch.setattr(miner, "coletar_urls_feed", lambda feed, **k: [] if "/ok" in feed else (_ for _ in ()).throw(FeedFetchError()))

    with pytest.raises(miner.MinerRunError):
        miner.executar_rodada(5)
    output = capsys.readouterr().out
    assert "Rodada parcial" in output
    assert "falharam" in output


def test_valid_empty_feed_is_success(monkeypatch, capsys):
    monkeypatch.setenv("MINER_FEEDS", "https://93.184.216.34/list")
    monkeypatch.setattr(miner, "coletar_urls_feed", lambda *a, **k: [])

    assert miner.executar_rodada(5) == 0
    assert "falharam" not in capsys.readouterr().out


def test_invalid_configuration_raises_sanitized_execution_error(monkeypatch):
    monkeypatch.setenv("MINER_FEEDS", ",".join(["https://feed.example/list"] * (miner.MAX_FEEDS + 1)))
    with pytest.raises(miner.MinerRunError):
        miner.executar_rodada(5)
    with pytest.raises(miner.MinerRunError):
        miner.executar_rodada(0)


def test_cli_once_returns_nonzero_on_failure_and_zero_on_empty_success(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["miner", "--once"])
    monkeypatch.setattr(miner, "executar_rodada", lambda **k: (_ for _ in ()).throw(miner.MinerRunError("SECRET")))
    assert miner.main() == 1
    failed_output = capsys.readouterr().out
    assert "Falha na rodada" in failed_output
    assert "SECRET" not in failed_output
    assert "nova(s) URL(s)" not in failed_output

    monkeypatch.setattr(sys, "argv", ["miner", "--once"])
    monkeypatch.setattr(miner, "executar_rodada", lambda **k: 0)
    assert miner.main() == 0
    assert "0 nova(s) URL(s)" in capsys.readouterr().out


def test_continuous_loop_sanitizes_failure_and_sleeps_before_retry(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["miner", "--interval", "30"])
    monkeypatch.setattr(miner, "executar_rodada", lambda **k: (_ for _ in ()).throw(RuntimeError("https://secret.example/?token=SECRET")))
    sleeps = []

    def stop_after_one_sleep(seconds):
        sleeps.append(seconds)
        raise KeyboardInterrupt

    monkeypatch.setattr(miner.time, "sleep", stop_after_one_sleep)
    with pytest.raises(KeyboardInterrupt):
        miner.main()
    output = capsys.readouterr().out
    assert "Falha na rodada; detalhes omitidos" in output
    assert "SECRET" not in output
    assert "nova(s) URL(s)" not in output
    assert sleeps == [30]
