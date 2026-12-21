#!/usr/bin/env bash
# verificar_isolamento.sh — verificação LOCAL e SINTÉTICA de isolamento de rede.
#
# Objetivo: medir o que o ambiente de execução realmente permite, sem gerar
# tráfego para a internet, sem consultar serviços de metadados reais e sem
# usar dados reais. Todos os destinos usados são locais (loopback) ou
# inalcançáveis por construção (namespace de rede sem interfaces/rotas).
#
# IMPORTANTE (limitação): uma rede isolada de contêiner/namespace testa
# REGRAS, mas NÃO demonstra por si só a fronteira de segurança necessária
# para navegação com conteúdo não confiável. Este script NÃO habilita o
# worker do bot isolado; ele permanece bloqueado.
#
# Controles positivos (v2):
#   - loopback: confirma que o servidor local ACEITOU a conexão (não só que
#     o cliente não deu erro);
#   - redirecionamento: confirma que o servidor local RECEBEU o pedido e
#     respondeu 302, e que o cliente segue redirecionamento para um destino
#     local (controle positivo) antes de testar o destino inalcançável;
#   - falha segura: confirma que o listener funcionava ANTES de derrubar o
#     loopback, exige sucesso de `ip link set lo down`, verifica o estado da
#     interface e só então exige a falha da conexão;
#   - classificação de erros: só erros de rede esperados contam como
#     bloqueio; erro inesperado do próprio teste é FALHA.
#
# Uso:
#   bash scripts/verificar_isolamento.sh [--json]
#
# Saída: relatório legível (ou JSON com --json) e código de saída:
#   0 = todas as verificações se comportaram como esperado
#   2 = alguma verificação falhou (isolamento NÃO demonstrado)
#   3 = ambiente sem suporte a namespace de rede (verificação parcial)

set -u

JSON=0
[ "${1:-}" = "--json" ] && JSON=1

PY="${PYTHON:-python3}"
TMPDIR_RUN="$(mktemp -d "${TMPDIR:-/tmp}/verif-isolamento.XXXXXX")"
trap 'rm -rf "$TMPDIR_RUN"' EXIT

FAIL=0
PARTIAL=0
RESULTS="$TMPDIR_RUN/resultados.tsv"
: > "$RESULTS"

registrar() { # nome | esperado | observado | status
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >> "$RESULTS"
  [ "$4" = "FALHA" ] && FAIL=1
  [ "$4" = "PARCIAL" ] && PARTIAL=1
  return 0
}

# ---------------------------------------------------------------------------
# 0. Ambiente
# ---------------------------------------------------------------------------
KERNEL="$(uname -sr)"
PYVER="$("$PY" --version 2>&1)"
UID_NOW="$(id -u)"
CAPS="$(grep -E '^CapEff:' /proc/self/status 2>/dev/null | awk '{print $2}')"
HAS_UNSHARE=0
if command -v unshare >/dev/null 2>&1 && unshare -n true 2>/dev/null; then
  HAS_UNSHARE=1
fi
HAS_IP=0
command -v ip >/dev/null 2>&1 && HAS_IP=1

# ---------------------------------------------------------------------------
# 1. Canário de loopback (fora do namespace): bind/listen/accept + connect
#    Controle positivo: exige que o accept() tenha recebido a conexão.
# ---------------------------------------------------------------------------
canario_loopback() {
  "$PY" - "$1" <<'PY'
import socket, sys, threading
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
host = "::1" if fam == socket.AF_INET6 else "127.0.0.1"
srv = socket.socket(fam, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind((host, 0))
srv.listen(1)
srv.settimeout(3)
port = srv.getsockname()[1]
accepted = {"v": False}
def acc():
    try:
        c, _ = srv.accept()
        c.close()
        accepted["v"] = True
    except Exception:
        pass
t = threading.Thread(target=acc, daemon=True)
t.start()
try:
    c = socket.socket(fam, socket.SOCK_STREAM)
    c.settimeout(3)
    c.connect((host, port))
    c.close()
    t.join(timeout=3)
    print("CONECTOU_E_ACEITO" if accepted["v"] else "CONECTOU_SEM_ACCEPT")
except Exception as e:
    print("ERRO:%s" % type(e).__name__)
finally:
    srv.close()
PY
}

R4="$(canario_loopback 4 2>&1)"
if [ "$R4" = "CONECTOU_E_ACEITO" ]; then
  registrar "loopback_ipv4_127.0.0.1" "conecta" "$R4" "OK"
else
  registrar "loopback_ipv4_127.0.0.1" "conecta" "$R4" "FALHA"
fi

R6="$(canario_loopback 6 2>&1)"
if [ "$R6" = "CONECTOU_E_ACEITO" ]; then
  registrar "loopback_ipv6_::1" "conecta" "$R6" "OK"
else
  registrar "loopback_ipv6_::1" "conecta" "$R6" "FALHA"
fi

# ---------------------------------------------------------------------------
# 2. Sondas dentro de namespace de rede sem interfaces (unshare -n)
#    Nenhum pacote pode sair: não há rota. As tentativas falham localmente.
#    Só erros de rede esperados contam como bloqueio.
# ---------------------------------------------------------------------------
if [ "$HAS_UNSHARE" -eq 1 ]; then
  PROBE="$TMPDIR_RUN/probe.py"
  cat > "$PROBE" <<'PY'
import errno, json, socket, sys

ESPERADOS = {
    errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED,
    errno.EADDRNOTAVAIL, errno.EINVAL, errno.ENETDOWN,
}

def classifica(e):
    if isinstance(e, socket.gaierror):
        return "BLOQUEADO:gaierror"
    if isinstance(e, TimeoutError):
        return "BLOQUEADO:timeout"
    if isinstance(e, OSError) and e.errno in ESPERADOS:
        return "BLOQUEADO:%s" % errno.errorcode.get(e.errno, e.errno)
    # urllib embrulha o erro de socket em URLError; olha a causa
    causa = getattr(e, "reason", None)
    if causa is not None and causa is not e:
        return classifica(causa)
    return "INESPERADO:%s:%s" % (type(e).__name__, getattr(e, "errno", None))

def tenta(fam, addr, port=443, timeout=2.0):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((addr, port))
        return "CONECTOU"
    except Exception as e:
        return classifica(e)
    finally:
        s.close()

out = {}
out["ipv4_publico_192.0.2.1"] = tenta(socket.AF_INET, "192.0.2.1")
out["ipv4_metadados_169.254.169.254"] = tenta(socket.AF_INET, "169.254.169.254", 80)
out["ipv4_privada_10.0.0.1"] = tenta(socket.AF_INET, "10.0.0.1")
out["ipv4_privada_172.16.0.1"] = tenta(socket.AF_INET, "172.16.0.1")
out["ipv4_privada_192.168.0.1"] = tenta(socket.AF_INET, "192.168.0.1")
out["ipv6_publico_2001:db8::1"] = tenta(socket.AF_INET6, "2001:db8::1")
out["ipv6_ula_fc00::1"] = tenta(socket.AF_INET6, "fc00::1")
out["ipv6_linklocal_fe80::1"] = tenta(socket.AF_INET6, "fe80::1")
try:
    socket.getaddrinfo("exemplo-sintetico.invalid", 443)
    out["dns_nome_sintetico"] = "RESOLVEU"
except Exception as e:
    out["dns_nome_sintetico"] = classifica(e)

# Redirecionamento com controles positivos:
#  (a) servidor local registra que RECEBEU o pedido e respondeu 302;
#  (b) cliente segue 302 para um destino LOCAL e obtém 200 (prova que o
#      cliente realmente segue redirecionamentos);
#  (c) só então o 302 aponta para destino inalcançável e exige bloqueio.
import http.server, threading, urllib.request

recebidos = {"redirect": 0, "local": 0}

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/final":
            recebidos["local"] += 1
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/para-local":
            recebidos["redirect"] += 1
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:%d/final" % self.server.server_address[1])
            self.end_headers()
        else:
            recebidos["redirect"] += 1
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
    def log_message(self, *a):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), H)
port = srv.server_address[1]
th = threading.Thread(target=srv.serve_forever, daemon=True)
th.start()
try:
    # (b) controle positivo: redirect local deve ser seguido até 200
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/para-local" % port, timeout=2) as r:
            out["redirect_controle_positivo_local"] = "SEGUIU_200" if r.status == 200 else "STATUS:%s" % r.status
    except Exception as e:
        out["redirect_controle_positivo_local"] = "FALHOU:%s" % type(e).__name__
    # (c) redirect para destino inalcançável
    antes = recebidos["redirect"]
    try:
        urllib.request.urlopen("http://127.0.0.1:%d/para-metadados" % port, timeout=2)
        out["redirect_para_metadados"] = "SEGUIU"
    except Exception as e:
        if recebidos["redirect"] > antes:
            out["redirect_para_metadados"] = classifica(e)
        else:
            out["redirect_para_metadados"] = "SEM_CONTROLE_POSITIVO:servidor_nao_recebeu"
finally:
    srv.shutdown()
    srv.server_close()
print(json.dumps(out))
PY

  # Dentro de um namespace novo o loopback nasce DOWN; subimos lo para que
  # os controles positivos locais (redirect e listener) possam funcionar.
  if [ "$HAS_IP" -eq 1 ]; then
    NS_OUT="$(unshare -n sh -c 'ip link set lo up 2>/dev/null; exec "$0" "$1"' "$PY" "$PROBE" 2>&1)"
  else
    NS_OUT="$(unshare -n "$PY" "$PROBE" 2>&1)"
  fi
  if printf '%s' "$NS_OUT" | grep -q '^{'; then
    while IFS=$'\t' read -r k v; do
      case "$k" in
        redirect_controle_positivo_local)
          if [ "$v" = "SEGUIU_200" ]; then
            registrar "netns_$k" "segue_200" "$v" "OK"
          else
            registrar "netns_$k" "segue_200" "$v" "FALHA"
          fi
          ;;
        *)
          case "$v" in
            CONECTOU|RESOLVEU|SEGUIU) registrar "netns_$k" "bloqueado" "$v" "FALHA" ;;
            BLOQUEADO:*) registrar "netns_$k" "bloqueado" "$v" "OK" ;;
            *) registrar "netns_$k" "bloqueado" "$v" "FALHA" ;;
          esac
          ;;
      esac
    done < <(printf '%s' "$NS_OUT" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); [print(k+"\t"+str(v)) for k,v in d.items()]')
  else
    registrar "netns_sondas" "executa" "saida_invalida:${NS_OUT:0:120}" "FALHA"
  fi

  # 3. Falha segura: com listener ativo (controle positivo), derrubar o
  #    loopback dentro do namespace, exigir sucesso do comando, verificar o
  #    estado da interface e confirmar que a conexão ao listener falha.
  if [ "$HAS_IP" -eq 1 ]; then
    FS_SCRIPT="$TMPDIR_RUN/falha_segura.sh"
    cat > "$FS_SCRIPT" <<'SH'
set -u
PY="$1"
ip link set lo up 2>/dev/null || true
# controle positivo: listener em loopback deve aceitar conexão antes
"$PY" - <<'PY'
import socket, threading
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0)); srv.listen(1); srv.settimeout(3)
port = srv.getsockname()[1]
ok = {"v": False}
def acc():
    try:
        c, _ = srv.accept(); c.close(); ok["v"] = True
    except Exception:
        pass
t = threading.Thread(target=acc, daemon=True); t.start()
try:
    c = socket.socket(); c.settimeout(3); c.connect(("127.0.0.1", port)); c.close()
    t.join(timeout=3)
    print("ANTES_CONECTOU" if ok["v"] else "ANTES_SEM_ACCEPT")
except Exception as e:
    print("ANTES_ERRO:%s" % type(e).__name__)
finally:
    srv.close()
PY
if ! ip link set lo down; then
  echo "LO_DOWN_FALHOU"
  exit 0
fi
ESTADO="$(ip link show lo 2>/dev/null | head -1)"
case "$ESTADO" in
  *"state DOWN"*|*"<"*"DOWN"*) : ;;
  *) echo "LO_NAO_FICOU_DOWN:$ESTADO"; exit 0 ;;
esac
"$PY" - <<'PY'
import errno, socket
s = socket.socket(); s.settimeout(2)
try:
    s.connect(("127.0.0.1", 9))
    print("DEPOIS_CONECTOU")
except TimeoutError:
    print("DEPOIS_BLOQUEADO:timeout")
except OSError as e:
    if e.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ECONNREFUSED, errno.EADDRNOTAVAIL, errno.ENETDOWN):
        print("DEPOIS_BLOQUEADO:%s" % errno.errorcode.get(e.errno, e.errno))
    else:
        print("DEPOIS_INESPERADO:%s" % e.errno)
except Exception as e:
    print("DEPOIS_INESPERADO:%s" % type(e).__name__)
PY
SH
    FS_OUT="$(unshare -n sh "$FS_SCRIPT" "$PY" 2>&1)"
    case "$FS_OUT" in
      *ANTES_CONECTOU*DEPOIS_BLOQUEADO:*)
        registrar "falha_segura_lo_down" "bloqueado" "antes=conectou;depois=bloqueado" "OK" ;;
      *)
        registrar "falha_segura_lo_down" "bloqueado" "$(printf '%s' "$FS_OUT" | tr '\n' ';' | cut -c1-120)" "FALHA" ;;
    esac
  else
    registrar "falha_segura_lo_down" "bloqueado" "ip_ausente" "PARCIAL"
  fi
else
  registrar "netns_sondas" "executa" "unshare_indisponivel" "PARCIAL"
fi

# ---------------------------------------------------------------------------
# 4. Relatório
# ---------------------------------------------------------------------------
if [ "$JSON" -eq 1 ]; then
  "$PY" - "$RESULTS" "$KERNEL" "$PYVER" "$UID_NOW" "$CAPS" "$HAS_UNSHARE" <<'PY'
import json, sys
res, kernel, pyver, uid, caps, unshare = sys.argv[1:7]
itens = []
with open(res) as f:
    for line in f:
        n, e, o, s = line.rstrip("\n").split("\t")
        itens.append({"verificacao": n, "esperado": e, "observado": o, "status": s})
print(json.dumps({
    "ambiente": {"kernel": kernel, "python": pyver, "uid": uid,
                 "cap_eff": caps, "unshare_net": unshare == "1"},
    "verificacoes": itens,
    "limitacao": "Rede isolada testa regras, nao demonstra a fronteira de seguranca para navegacao com conteudo nao confiavel. Worker permanece bloqueado.",
}, ensure_ascii=False, indent=2))
PY
else
  echo "== Verificação de isolamento (local, sintética) =="
  echo "Ambiente: $KERNEL | $PYVER | uid=$UID_NOW | CapEff=$CAPS | unshare -n: $([ "$HAS_UNSHARE" -eq 1 ] && echo sim || echo nao)"
  echo
  printf '%-42s %-12s %-34s %s\n' "VERIFICACAO" "ESPERADO" "OBSERVADO" "STATUS"
  while IFS=$'\t' read -r n e o s; do
    printf '%-42s %-12s %-34s %s\n' "$n" "$e" "$o" "$s"
  done < "$RESULTS"
  echo
  echo "LIMITAÇÃO: rede isolada testa regras, mas NÃO demonstra a fronteira de"
  echo "segurança necessária para navegação com conteúdo não confiável."
  echo "O worker do bot isolado permanece BLOQUEADO."
fi

if [ "$FAIL" -eq 1 ]; then
  exit 2
elif [ "$PARTIAL" -eq 1 ]; then
  exit 3
fi
exit 0
