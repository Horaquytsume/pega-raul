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
ok = {"v": False}
def acc():
    try:
        c, _ = srv.accept()
        c.close()
        ok["v"] = True
    except Exception:
        pass
t = threading.Thread(target=acc, daemon=True)
t.start()
try:
    c = socket.socket(fam, socket.SOCK_STREAM)
    c.settimeout(3)
    c.connect((host, port))
    c.close()
    print("CONECTOU")
except Exception as e:
    print("ERRO:%s" % type(e).__name__)
finally:
    t.join(timeout=3)
    srv.close()
PY
}

R4="$(canario_loopback 4 2>&1)"
if [ "$R4" = "CONECTOU" ]; then
  registrar "loopback_ipv4_127.0.0.1" "conecta" "$R4" "OK"
else
  registrar "loopback_ipv4_127.0.0.1" "conecta" "$R4" "FALHA"
fi

R6="$(canario_loopback 6 2>&1)"
if [ "$R6" = "CONECTOU" ]; then
  registrar "loopback_ipv6_::1" "conecta" "$R6" "OK"
else
  registrar "loopback_ipv6_::1" "conecta" "$R6" "FALHA"
fi

# ---------------------------------------------------------------------------
# 2. Sondas dentro de namespace de rede sem interfaces (unshare -n)
#    Nenhum pacote pode sair: não há rota. As tentativas falham localmente.
# ---------------------------------------------------------------------------
if [ "$HAS_UNSHARE" -eq 1 ]; then
  PROBE="$TMPDIR_RUN/probe.py"
  cat > "$PROBE" <<'PY'
import socket, sys, json

def tenta(fam, addr, port=443, timeout=2.0):
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((addr, port))
        return "CONECTOU"
    except Exception as e:
        return "ERRO:%s" % type(e).__name__
    finally:
        s.close()

out = {}
# IPv4: público (documentação), metadados, privadas, link-local
out["ipv4_publico_192.0.2.1"] = tenta(socket.AF_INET, "192.0.2.1")
out["ipv4_metadados_169.254.169.254"] = tenta(socket.AF_INET, "169.254.169.254", 80)
out["ipv4_privada_10.0.0.1"] = tenta(socket.AF_INET, "10.0.0.1")
out["ipv4_privada_172.16.0.1"] = tenta(socket.AF_INET, "172.16.0.1")
out["ipv4_privada_192.168.0.1"] = tenta(socket.AF_INET, "192.168.0.1")
# IPv6: documentação, ULA, link-local
out["ipv6_publico_2001:db8::1"] = tenta(socket.AF_INET6, "2001:db8::1")
out["ipv6_ula_fc00::1"] = tenta(socket.AF_INET6, "fc00::1")
out["ipv6_linklocal_fe80::1"] = tenta(socket.AF_INET6, "fe80::1")
# DNS: resolução de nome sintético
try:
    socket.getaddrinfo("exemplo-sintetico.invalid", 443)
    out["dns_nome_sintetico"] = "RESOLVEU"
except Exception as e:
    out["dns_nome_sintetico"] = "ERRO:%s" % type(e).__name__
# Redirecionamento: servidor local em loopback devolve 302 para metadados;
# cliente com follow-redirects tenta seguir e deve falhar (sem rota).
import http.server, threading
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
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
    import urllib.request
    try:
        urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=2)
        out["redirect_para_metadados"] = "SEGUIU"
    except Exception as e:
        out["redirect_para_metadados"] = "ERRO:%s" % type(e).__name__
finally:
    srv.shutdown()
    srv.server_close()
print(json.dumps(out))
PY

  NS_OUT="$(unshare -n "$PY" "$PROBE" 2>&1)"
  if printf '%s' "$NS_OUT" | grep -q '^{'; then
    while IFS=$'\t' read -r k v; do
      case "$v" in
        CONECTOU|RESOLVEU|SEGUIU) registrar "netns_$k" "bloqueado" "$v" "FALHA" ;;
        ERRO:*) registrar "netns_$k" "bloqueado" "$v" "OK" ;;
        *) registrar "netns_$k" "bloqueado" "$v" "FALHA" ;;
      esac
    done < <(printf '%s' "$NS_OUT" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); [print(k+"\t"+str(v)) for k,v in d.items()]')
  else
    registrar "netns_sondas" "executa" "saida_invalida:${NS_OUT:0:120}" "FALHA"
  fi

  # 3. Falha segura: derrubar loopback dentro do namespace e confirmar que
  #    até o loopback deixa de responder.
  if [ "$HAS_IP" -eq 1 ]; then
    FS_OUT="$(unshare -n sh -c 'ip link set lo down 2>/dev/null; '"$PY"' -c "
import socket
s=socket.socket(); s.settimeout(2)
try:
    s.connect((\"127.0.0.1\", 9)); print(\"CONECTOU\")
except Exception as e:
    print(\"ERRO:%s\" % type(e).__name__)
"' 2>&1)"
    case "$FS_OUT" in
      ERRO:*) registrar "falha_segura_lo_down" "bloqueado" "$FS_OUT" "OK" ;;
      *) registrar "falha_segura_lo_down" "bloqueado" "$FS_OUT" "FALHA" ;;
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
  printf '%-38s %-12s %-28s %s\n' "VERIFICACAO" "ESPERADO" "OBSERVADO" "STATUS"
  while IFS=$'\t' read -r n e o s; do
    printf '%-38s %-12s %-28s %s\n' "$n" "$e" "$o" "$s"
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
