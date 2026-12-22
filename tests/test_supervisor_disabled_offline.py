"""Offline regression checks for the intentionally disabled supervisor."""
import socket
import subprocess
import threading

import pytest
import railway_supervisor as supervisor
from railway_supervisor import RuntimeConfig


def _forbid_network(*_args, **_kwargs):
    raise AssertionError("network/socket access is forbidden in this offline test")


def _forbid_subprocess(*_args, **_kwargs):
    raise AssertionError("real subprocess launch is forbidden in this offline test")


def _block_io(monkeypatch):
    monkeypatch.setattr(socket, "socket", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(subprocess, "Popen", _forbid_subprocess)


@pytest.mark.parametrize("flag", [None, "", "disabled", "enable-explicitly "])
def test_disabled_supervisor_exits_successfully_without_io(monkeypatch, capsys, flag):
    if flag is None:
        monkeypatch.delenv("PEGA_RAILWAY_EXPERIMENTAL", raising=False)
    else:
        monkeypatch.setenv("PEGA_RAILWAY_EXPERIMENTAL", flag)
    monkeypatch.setattr(
        supervisor, "validate_config",
        lambda: (_ for _ in ()).throw(AssertionError("disabled mode must not validate/start")),
    )
    _block_io(monkeypatch)

    assert supervisor.main() == 0
    assert "desativado intencionalmente" in capsys.readouterr().err


def test_invalid_config_still_fails_closed_without_io(monkeypatch, capsys):
    monkeypatch.setenv("PEGA_RAILWAY_EXPERIMENTAL", "enable-explicitly")
    monkeypatch.delenv("PORT", raising=False)
    _block_io(monkeypatch)

    assert supervisor.main() == 2
    error = capsys.readouterr().err
    assert "Configuração recusada" in error
    assert "PORT" in error


def test_all_opt_ins_and_miner_flag_still_launch_gateway_only_offline(monkeypatch, tmp_path):
    _block_io(monkeypatch)
    monkeypatch.setenv("PEGA_RAILWAY_EXPERIMENTAL", "enable-explicitly")
    monkeypatch.setenv("PEGA_SYNTHETIC_DATA_ONLY", "enable-explicitly")
    monkeypatch.setenv("PEGA_LOCAL_TUNNEL_TEST", "enable-explicitly")
    monkeypatch.setenv("PEGA_RAILWAY_MINER", "enable-explicitly")

    class FakeProcess:
        def __init__(self):
            self.terminated = False

        def poll(self):
            return -15 if self.terminated else None

        def terminate(self):
            self.terminated = True

        def wait(self, timeout=None):
            return self.poll()

        def kill(self):
            self.terminated = True

    launched = []

    def fake_factory(command, **kwargs):
        process = FakeProcess()
        launched.append((command, kwargs, process))
        return process

    stop = threading.Event()

    def stop_after_gateway_started(_delay):
        stop.set()

    result = supervisor.run_supervised(
        RuntimeConfig(8080, str(tmp_path / "synthetic.sqlite3")),
        env={
            "PEGA_RAILWAY_EXPERIMENTAL": "enable-explicitly",
            "PEGA_SYNTHETIC_DATA_ONLY": "enable-explicitly",
            "PEGA_LOCAL_TUNNEL_TEST": "enable-explicitly",
            "PEGA_RAILWAY_MINER": "enable-explicitly",
            "MINER_INTERVAL": "1",
            "APP_ORIGIN": "http://localhost:8080",
        },
        process_factory=fake_factory,
        readiness=lambda _port, _process: True,
        stop_event=stop,
        sleep_fn=stop_after_gateway_started,
    )

    assert result == 0
    assert len(launched) == 1
    command, _kwargs, process = launched[0]
    assert "uvicorn" in command
    assert "agente_mineracao" not in command
    assert "--workers" in command and command[command.index("--workers") + 1] == "1"
    assert process.terminated  # cleanup of the mocked gateway; no child worker exists


def test_main_with_valid_config_calls_supervisor_without_real_io(monkeypatch):
    _block_io(monkeypatch)
    monkeypatch.setenv("PEGA_RAILWAY_EXPERIMENTAL", "enable-explicitly")
    config = RuntimeConfig(8080, "/data/synthetic.sqlite3")
    monkeypatch.setattr(supervisor, "validate_config", lambda: config)
    calls = []

    def fake_run(given_config, *, stop_event):
        calls.append((given_config, stop_event))
        return 7

    monkeypatch.setattr(supervisor, "run_supervised", fake_run)
    assert supervisor.main() == 7
    assert len(calls) == 1 and calls[0][0] == config
