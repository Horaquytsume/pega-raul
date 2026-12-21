"""Offline/private-test launcher: exactly one gateway process; miner is not launchable."""
from __future__ import annotations
import http.client, json, os, re, signal, subprocess, sys, threading, time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping
from urllib.parse import urlsplit

from scripts.runtime_readiness import check_runtime_readiness

VOLUME_ROOT=Path('/data')
DB_NAME_RE=re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:db|sqlite|sqlite3)\Z')
REQUIRED_GATEWAY_ENV=('API_KEY','WEB_PASSWORD_HASH','APP_ORIGIN')
LOCAL_TUNNEL_FLAGS=('PEGA_RAILWAY_EXPERIMENTAL','PEGA_SYNTHETIC_DATA_ONLY','PEGA_LOCAL_TUNNEL_TEST')
class ConfigError(ValueError): pass
@dataclass(frozen=True)
class RuntimeConfig:
    port:int
    db_path:str

def validate_config(env:Mapping[str,str]|None=None,*,volume_root:Path=VOLUME_ROOT,mount_checker:Callable[[str],bool]=os.path.ismount)->RuntimeConfig:
    env=os.environ if env is None else env
    raw_port=env.get('PORT','')
    if not re.fullmatch(r'[1-9][0-9]{0,4}',raw_port): raise ConfigError('PORT ausente ou inválido; esperado inteiro decimal entre 1 e 65535.')
    port=int(raw_port)
    if not 1<=port<=65535: raise ConfigError('PORT fora do intervalo permitido.')
    raw_db=env.get('DB_PATH','')
    if not raw_db or not os.path.isabs(raw_db): raise ConfigError('DB_PATH obrigatório e absoluto dentro do volume /data.')
    root=Path(volume_root); path=Path(raw_db)
    if not root.is_absolute() or path.parent!=root or not DB_NAME_RE.fullmatch(path.name): raise ConfigError('DB_PATH deve ser arquivo SQLite diretamente sob /data.')
    if not root.exists() or not root.is_dir() or root.is_symlink(): raise ConfigError('Volume /data ausente ou inseguro.')
    try:
        if root.resolve(strict=True)!=root: raise ConfigError('Raiz do volume contém redirecionamento.')
    except OSError: raise ConfigError('Não foi possível validar o volume /data.') from None
    if not mount_checker(str(root)): raise ConfigError('/data não é ponto de montagem; inicialização recusada.')
    if path.is_symlink() or (path.exists() and not path.is_file()) or os.path.realpath(raw_db)!=raw_db: raise ConfigError('DB_PATH contém arquivo inseguro ou redirecionamento.')
    for key in REQUIRED_GATEWAY_ENV:
        if not env.get(key): raise ConfigError(f'Variável obrigatória ausente: {key}.')
    if any(key in env for key in LOCAL_TUNNEL_FLAGS[1:]) and any(env.get(key)!='enable-explicitly' for key in LOCAL_TUNNEL_FLAGS):
        raise ConfigError('Modo HTTP local exige os três opt-ins explícitos de teste sintético.')
    if all(env.get(key)=='enable-explicitly' for key in LOCAL_TUNNEL_FLAGS):
        if 'synthetic' not in path.name.lower(): raise ConfigError('Modo de túnel exige DB_PATH com nome sintético explícito.')
    return RuntimeConfig(port,raw_db)

def gateway_ready(port:int,timeout:float=1.0,*,host:str|None=None)->bool:
    """Probe only loopback /auth/session; does not authenticate, touch feeds or query DB."""
    conn=http.client.HTTPConnection('127.0.0.1',port,timeout=timeout)
    try:
        headers={'Connection':'close'}
        if host: headers['Host']=host
        conn.request('GET','/auth/session',headers=headers); response=conn.getresponse()
        if response.status!=200: return False
        body=response.read(1024)
        return len(body)<1024 and json.loads(body)=={'authenticated':False}
    except (OSError,ValueError,http.client.HTTPException): return False
    finally: conn.close()

def wait_for_gateway(port:int,gateway:subprocess.Popen,*,timeout:float=60.0,probe:Callable[[int],bool]=gateway_ready,sleep_fn:Callable[[float],None]=time.sleep,stop_event:threading.Event|None=None)->bool:
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if (stop_event is not None and stop_event.is_set()) or gateway.poll() is not None: return False
        if probe(port): return True
        sleep_fn(.2)
    return False

def _stop_processes(processes:list[subprocess.Popen],grace_seconds:float=10.0)->None:
    for proc in processes:
        if proc.poll() is None:
            try: proc.terminate()
            except ProcessLookupError: pass
    deadline=time.monotonic()+grace_seconds
    for proc in processes:
        if proc.poll() is None:
            try: proc.wait(timeout=max(0.0,deadline-time.monotonic()))
            except subprocess.TimeoutExpired:
                try: proc.kill()
                except ProcessLookupError: pass
    for proc in processes:
        if proc.poll() is None:
            try: proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired: pass

def run_supervised(config:RuntimeConfig,*,env:Mapping[str,str]|None=None,process_factory:Callable[...,subprocess.Popen]=subprocess.Popen,readiness:Callable[[int,subprocess.Popen],bool]|None=None,stop_event:threading.Event|None=None,sleep_fn:Callable[[float],None]=time.sleep)->int:
    """Start one gateway worker only. Miner variables are ignored and no miner is importable here."""
    source_env=os.environ if env is None else env; stop_event=stop_event or threading.Event()
    child_env=dict(source_env); child_env['PORT']=str(config.port); child_env['DB_PATH']=config.db_path
    root=Path(__file__).resolve().parent; paths=[str(root/'backend'),str(root)]
    if child_env.get('PYTHONPATH'): paths.append(child_env['PYTHONPATH'])
    child_env['PYTHONPATH']=os.pathsep.join(paths)
    cmd=[sys.executable,'-m','uvicorn','web_gateway:app','--app-dir',str(root),'--host','0.0.0.0','--port',str(config.port),'--workers','1']
    processes=[]
    try:
        gateway=process_factory(cmd,cwd=str(root),env=child_env); processes.append(gateway)
        host=urlsplit(child_env.get('APP_ORIGIN','')).netloc
        ready=readiness or (lambda p,proc:wait_for_gateway(p,proc,stop_event=stop_event,probe=lambda n:gateway_ready(n,host=host)))
        if not ready(config.port,gateway): print('[SUPERVISOR] Gateway não ficou pronto; encerrando.',flush=True); return 1
        if stop_event.is_set(): return 0
        print('[SUPERVISOR] Gateway pronto; minerador permanentemente desabilitado nesta cópia.',flush=True)
        while not stop_event.is_set():
            if gateway.poll() is not None: print('[SUPERVISOR] Gateway encerrou; finalizando.',flush=True); return 1
            sleep_fn(.25)
        return 0
    finally: _stop_processes(processes)

def storage_preflight(env:Mapping[str,str]|None=None)->dict:
    """Run the non-network storage probe before any supervised process starts."""
    return check_runtime_readiness(env,volume_root=VOLUME_ROOT)

def main()->int:
    if os.environ.get('PEGA_RAILWAY_EXPERIMENTAL')!='enable-explicitly':
        print('[SUPERVISOR] Experimento desativado; nenhum processo iniciado.',file=sys.stderr,flush=True); return 2
    try: config=validate_config()
    except ConfigError as exc: print(f'[SUPERVISOR] Configuração recusada: {exc}',file=sys.stderr,flush=True); return 2
    try:
        preflight=storage_preflight()
    except Exception:
        print('[SUPERVISOR] Preflight de armazenamento falhou; nenhum processo iniciado.',file=sys.stderr,flush=True); return 2
    if not isinstance(preflight,dict) or preflight.get('ready') is not True:
        print('[SUPERVISOR] Preflight de armazenamento reprovado; nenhum processo iniciado.',file=sys.stderr,flush=True); return 2
    stopped=threading.Event(); old={}
    def request_stop(_signum,_frame): stopped.set()
    for sig in (signal.SIGTERM,signal.SIGINT): old[sig]=signal.signal(sig,request_stop)
    try: return run_supervised(config,stop_event=stopped)
    finally:
        for sig,handler in old.items(): signal.signal(sig,handler)
if __name__=='__main__': raise SystemExit(main())
