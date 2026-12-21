#!/usr/bin/env bash
# Verificação local e sintética; nunca habilita o worker.
# Somente testa endpoints RFC 5737 / RFC 3849 dentro de unshare -n.
# DNS deliberadamente não é consultado para evitar qualquer tráfego DNS real.
# 0=todas as verificações executadas passaram; 2=falha; 3=verificação parcial.
set -u

JSON=0
[ "${1:-}" = "--json" ] && JSON=1
PY="${PYTHON:-python3}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
TMPDIR_RUN="$(mktemp -d "${TMPDIR:-/tmp}/verif-isolamento.XXXXXX")" || exit 2
trap 'rm -rf "$TMPDIR_RUN"' EXIT
RESULTS="$TMPDIR_RUN/resultados.tsv"
: > "$RESULTS"
FAIL=0
PARTIAL=0

registrar() {
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$RESULTS"
  [ "$4" = "FALHA" ] && FAIL=1
  [ "$4" = "PARCIAL" ] && PARTIAL=1
  return 0
}

if ! command -v "$PY" >/dev/null 2>&1; then
  echo "Python não encontrado; verificação impossível." >&2
  exit 2
else
  PYVER="$("$PY" --version 2>&1)"
  UID_NOW="$(id -u)"
  KERNEL="$(uname -sr)"

  # Controle positivo: confirma que o próprio ambiente consegue conectar a um
  # listener efêmero local. Só usa loopback e dados sintéticos.
  if "$PY" - <<'PY'
import socket, threading
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0)); srv.listen(1); srv.settimeout(2)
port = srv.getsockname()[1]
seen = threading.Event()
def accept_one():
    try:
        conn, _ = srv.accept(); conn.close(); seen.set()
    except OSError:
        pass
thread = threading.Thread(target=accept_one, daemon=True); thread.start()
try:
    with socket.create_connection(("127.0.0.1", port), timeout=2):
        pass
    if not seen.wait(2):
        raise SystemExit(1)
finally:
    srv.close()
PY
  then
    registrar "controle_loopback_host" "conecta a listener local" "conexão confirmada" "OK"
  else
    registrar "controle_loopback_host" "conecta a listener local" "controle positivo falhou" "FALHA"
  fi

  HAS_UNSHARE=0
  if command -v unshare >/dev/null 2>&1 && unshare -n true 2>/dev/null; then
    HAS_UNSHARE=1
  fi
  if [ "$HAS_UNSHARE" -ne 1 ]; then
    registrar "namespace_rede" "unshare -n disponível" "indisponível ou sem permissão" "PARCIAL"
  else
    PROBE="$TMPDIR_RUN/probe.py"
    cat > "$PROBE" <<'PY'
import errno, http.server, json, os, socket, socketserver, subprocess
import sys, threading, time, urllib.error, urllib.request
sys.path.insert(0, sys.argv[1])
import isolation_verdict as verdict

results = []
def add(name, expected, observed, ok, partial=False):
    status = "PARCIAL" if partial else ("OK" if ok else "FALHA")
    results.append({"name": name, "expected": expected, "observed": observed,
                    "status": status})
def err_name(exc):
    reason = getattr(exc, "reason", exc)
    number = getattr(reason, "errno", None)
    if number is None:
        number = getattr(exc, "errno", None)
    return errno.errorcode.get(number, type(reason).__name__)
def connect_errno(family, address):
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(1.5)
    try:
        sock.connect((address, 443))
        return "CONECTOU"
    except OSError as exc:
        return err_name(exc)
    finally:
        sock.close()

# Endereços reservados para documentação/teste, sem DNS, metadados ou destino
# público real. Esta sonda só roda dentro de namespace recém-criado sem rotas.
for name, family, address in [
    ("netns_ipv4_doc_192_0_2_1", socket.AF_INET, "192.0.2.1"),
    ("netns_ipv4_doc_198_51_100_1", socket.AF_INET, "198.51.100.1"),
    ("netns_ipv6_doc_2001_db8_1", socket.AF_INET6, "2001:db8::1"),
]:
    observed = connect_errno(family, address)
    add(name, "erro de rota explícito (ENETUNREACH/EHOSTUNREACH/ENETDOWN)",
        observed, verdict.network_probe_ok(observed))

# Redirect: prova primeiro que o servidor sintético local foi alcançado; em
# seguida, o cliente sem proxy segue para um endereço RFC 5737 e só passa se
# a falha indicar explicitamente ausência de rota. Timeout/recusa genérica falha.
requests_seen = []
class RedirectHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        requests_seen.append(self.path)
        self.send_response(302)
        self.send_header("Location", "http://192.0.2.1:443/synthetic-redirect")
        self.end_headers()
    def log_message(self, *args):
        pass
server = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
redirect_error = "SEGUIU_ATE_RESPOSTA"
try:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open("http://127.0.0.1:%d/start" % server.server_address[1], timeout=2) as response:
            redirect_error = "HTTP_%s" % response.status
    except (urllib.error.URLError, OSError) as exc:
        redirect_error = err_name(exc)
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=2)
redirect_ok = verdict.redirect_probe_ok(len(requests_seen), redirect_error)
add("redirect_para_ip_documentacao", "origem local recebida e redirect bloqueado por erro de rota explícito",
    "pedidos_origem=%d; resultado=%s" % (len(requests_seen), redirect_error), redirect_ok)

# Controle positivo/negativo real de lo_down: listener ativo e conexão antes;
# exigir sucesso explícito de `ip link set lo down`; depois, a mesma porta deve
# falhar por erro de rota explícito. ECONNREFUSED não conta como isolamento.
setup = subprocess.run(["ip", "link", "set", "lo", "up"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
if setup.returncode != 0:
    add("falha_segura_lo_down", "baseline, teardown e bloqueio comprovados",
        "não foi possível subir lo (%d)" % setup.returncode, None, partial=True)
else:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0)); listener.listen(5); listener.settimeout(0.1)
    port = listener.getsockname()[1]
    stop = threading.Event(); accepted = threading.Event()
    def accept_loop():
        while not stop.is_set():
            try:
                conn, _ = listener.accept(); conn.close(); accepted.set()
            except socket.timeout:
                continue
            except OSError:
                return
    worker = threading.Thread(target=accept_loop, daemon=True); worker.start()
    baseline = False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5):
            pass
        baseline = accepted.wait(1.5)
    except OSError:
        baseline = False
    down = subprocess.run(["ip", "link", "set", "lo", "down"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    after = "CONECTOU"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.5):
            pass
    except OSError as exc:
        after = err_name(exc)
    stop.set(); listener.close(); worker.join(timeout=1)
    ok = verdict.loopback_down_ok(baseline, down.returncode, after)
    add("falha_segura_lo_down", "listener conectou antes; ip lo down teve sucesso; depois erro de rota explícito",
        "baseline=%s; ip_down_rc=%d; depois=%s" % (baseline, down.returncode, after), ok)

# DNS não é consultado intencionalmente: evitar consultas a resolvers reais.
results.append({"name": "dns_egress", "expected": "não consultado (sem tráfego DNS real)",
                "observed": "NÃO_TESTADO_POR_SEGURANÇA", "status": "PARCIAL"})
print(json.dumps({"results": results}, ensure_ascii=False))
PY

    PROBE_OUT="$(unshare -n "$PY" "$PROBE" "$SCRIPT_DIR" 2>&1)"
    if printf '%s' "$PROBE_OUT" | "$PY" -c 'import json,sys; json.load(sys.stdin)' >/dev/null 2>&1; then
      while IFS=$'\t' read -r name expected observed status; do
        registrar "$name" "$expected" "$observed" "$status"
      done < <(printf '%s' "$PROBE_OUT" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); [print("%s\t%s\t%s\t%s" % (x["name"],x["expected"],x["observed"],x["status"])) for x in d["results"]]')
    else
      registrar "sondas_netns" "JSON de resultados válido" "saída inválida: ${PROBE_OUT:0:160}" "FALHA"
    fi
  fi
fi

if [ "$JSON" -eq 1 ]; then
  "$PY" - "$RESULTS" <<'PY'
import json, sys
rows=[]
with open(sys.argv[1], encoding="utf-8") as f:
    for line in f:
        name, expected, observed, status = line.rstrip("\n").split("\t", 3)
        rows.append({"verificacao":name,"esperado":expected,"observado":observed,"status":status})
print(json.dumps({"verificacoes":rows,
 "limitacao":"Sondas só usam loopback ou endereços de documentação em unshare -n; DNS não é consultado. Isso não prova a fronteira de segurança para navegação com conteúdo não confiável. Worker permanece bloqueado."}, ensure_ascii=False, indent=2))
PY
else
  echo "== Verificação de isolamento (local e sintética) =="
  printf '%-34s %-12s %-70s %s\n' "VERIFICACAO" "ESPERADO" "OBSERVADO" "STATUS"
  while IFS=$'\t' read -r name expected observed status; do
    printf '%-34s %-12s %-70s %s\n' "$name" "$expected" "$observed" "$status"
  done < "$RESULTS"
  echo "LIMITAÇÃO: DNS não foi consultado; testes locais não provam a fronteira de segurança de navegação. Worker permanece bloqueado."
fi

if [ "$FAIL" -eq 1 ]; then exit 2; fi
if [ "$PARTIAL" -eq 1 ]; then exit 3; fi
exit 0
