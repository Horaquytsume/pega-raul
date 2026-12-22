import http.server
import json
import os
import socketserver
import socket
import subprocess
import sys
import time
import threading
from pathlib import Path

import pytest

from railway_supervisor import ConfigError, RuntimeConfig, gateway_ready, run_supervised, validate_config


def env_for(db):
    return {"PORT": "8080", "DB_PATH": str(db), "API_KEY": "synthetic-api-key-0123456789abcdef",
            "WEB_PASSWORD_HASH": "$argon2id$v=19$m=65536,t=3,p=4$c3ludGhldGlj$c3ludGhldGlj",
            "APP_ORIGIN": "https://synthetic.invalid", "PEGA_RAILWAY_EXPERIMENTAL": "enable-explicitly"}


def test_config_requires_volume_direct_database_and_required_gateway_env(tmp_path):
    vol=tmp_path/'volume'; vol.mkdir(); db=vol/'synthetic.sqlite3'
    cfg=validate_config(env_for(db), volume_root=vol, mount_checker=lambda _p: True)
    assert cfg == RuntimeConfig(8080, str(db))
    with pytest.raises(ConfigError, match='ponto de montagem'):
        validate_config(env_for(db), volume_root=vol, mount_checker=lambda _p: False)
    for p in ('', 'relative.db', '/tmp/fallback.db', str(vol/'nested'/'db.sqlite')):
        with pytest.raises(ConfigError):
            validate_config({**env_for(db), 'DB_PATH':p}, volume_root=vol, mount_checker=lambda _p: True)
    for port in ('', '0', '65536', '+80', ' 80', '080'):
        with pytest.raises(ConfigError):
            validate_config({**env_for(db), 'PORT':port}, volume_root=vol, mount_checker=lambda _p: True)
    with pytest.raises(ConfigError, match='API_KEY'):
        validate_config({k:v for k,v in env_for(db).items() if k!='API_KEY'}, volume_root=vol, mount_checker=lambda _p: True)


def test_http_tunnel_mode_requires_all_opt_ins_and_synthetic_database(tmp_path):
    vol=tmp_path/'volume'; vol.mkdir(); db=vol/'synthetic.sqlite3'
    base=env_for(db)
    flags={'PEGA_RAILWAY_EXPERIMENTAL':'enable-explicitly',
           'PEGA_SYNTHETIC_DATA_ONLY':'enable-explicitly',
           'PEGA_LOCAL_TUNNEL_TEST':'enable-explicitly'}
    configured={**base, **flags, 'APP_ORIGIN':'http://localhost:8080'}
    assert validate_config(configured, volume_root=vol, mount_checker=lambda _p: True)==RuntimeConfig(8080,str(db))
    with pytest.raises(ConfigError, match='três opt-ins'):
        validate_config({**configured, 'PEGA_SYNTHETIC_DATA_ONLY':'disabled'}, volume_root=vol, mount_checker=lambda _p: True)
    with pytest.raises(ConfigError, match='sintético'):
        validate_config({**configured, 'DB_PATH':str(vol/'app.sqlite3')}, volume_root=vol, mount_checker=lambda _p: True)


def test_readiness_is_local_session_check_only():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == '/auth/session'
            body=b'{"authenticated":false}'
            self.send_response(200); self.send_header('Content-Length',str(len(body))); self.end_headers(); self.wfile.write(body)
        def log_message(self,*_): pass
    with socketserver.TCPServer(('127.0.0.1',0),Handler) as srv:
        t=threading.Thread(target=srv.serve_forever,daemon=True); t.start()
        try: assert gateway_ready(srv.server_address[1]) is True
        finally: srv.shutdown(); t.join(timeout=2)


def test_readiness_reaches_real_gateway_in_local_tunnel(tmp_path):
    from argon2 import PasswordHasher
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    host = f'localhost:{port}'
    env = dict(os.environ, API_KEY='synthetic-key-0123456789-0123456789',
               WEB_PASSWORD_HASH=PasswordHasher().hash('synthetic-password-long-enough-123'),
               APP_ORIGIN=f'http://{host}', DB_PATH=str(tmp_path/'synthetic.sqlite3'),
               PEGA_RAILWAY_EXPERIMENTAL='enable-explicitly',
               PEGA_SYNTHETIC_DATA_ONLY='enable-explicitly',
               PEGA_LOCAL_TUNNEL_TEST='enable-explicitly')
    proc = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'web_gateway:app', '--host',
                             '127.0.0.1', '--port', str(port)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic()+20
        while time.monotonic() < deadline and not gateway_ready(port, host=host):
            assert proc.poll() is None, 'gateway encerrou durante inicialização'
            time.sleep(0.1)
        assert gateway_ready(port, host=host)
        assert not gateway_ready(port)
        assert not gateway_ready(port, host='foreign.example')
    finally:
        proc.terminate()
        proc.wait(timeout=10)


class FakeProcess:
    def __init__(self, exit_after=None): self.exit_after=exit_after; self.poll_count=0; self.terminated=False
    def poll(self):
        self.poll_count+=1
        if self.terminated: return -15
        return 1 if self.exit_after and self.poll_count>=self.exit_after else None
    def terminate(self): self.terminated=True
    def wait(self,timeout=None): return self.poll()
    def kill(self): self.terminated=True


def test_only_gateway_is_started_even_if_miner_optin_is_set(tmp_path):
    launches=[]
    def factory(command,**kwargs):
        proc=FakeProcess(exit_after=2); launches.append((command,kwargs,proc)); return proc
    result=run_supervised(RuntimeConfig(8080,str(tmp_path/'synthetic.sqlite3')),
       env={'PEGA_RAILWAY_MINER':'enable-explicitly','MINER_INTERVAL':'1','API_KEY':'synthetic'},
       process_factory=factory,readiness=lambda _port,_proc:True,sleep_fn=lambda _s:None)
    assert result==1 and len(launches)==1
    cmd,kwargs,proc=launches[0]
    assert 'uvicorn' in cmd and '--workers' in cmd and cmd[cmd.index('--workers')+1]=='1'
    assert kwargs['env']['DB_PATH']==str(tmp_path/'synthetic.sqlite3')
    assert proc.poll() == 1  # it exited naturally; no worker was launched


def test_miner_never_starts_on_gateway_readiness_failure(tmp_path):
    launches=[]
    def factory(command,**kwargs):
        proc=FakeProcess(); launches.append((command,proc)); return proc
    result=run_supervised(RuntimeConfig(8080,str(tmp_path/'synthetic.sqlite3')), env={},
       process_factory=factory,readiness=lambda _p,_proc:False,sleep_fn=lambda _s:None)
    assert result==1 and len(launches)==1 and launches[0][1].terminated


def test_main_disabled_by_default(monkeypatch,capsys):
    import railway_supervisor as s
    monkeypatch.delenv('PEGA_RAILWAY_EXPERIMENTAL',raising=False)
    monkeypatch.setattr(s,'validate_config',lambda:pytest.fail('config must not run'))
    assert s.main()==0 and 'desativado' in capsys.readouterr().err
