# Preparação local — Pega Raul / teste privado sintético

**Não fazer deploy com este material ainda.** Esta cópia foi derivada do snapshot local `/tmp/pega-raul-security/pega-raul`, sem copiar banco, cache, credenciais ou registros. Nenhuma conta/projeto/serviço Railway foi alterado; não há push, domínio público nem segredo criado. O minerador foi removido do caminho de execução do supervisor desta cópia: `PEGA_RAILWAY_MINER`/`MINER_INTERVAL` não o habilitam. Há um único subprocesso Uvicorn (`--workers 1`), com a autenticação original e seus bloqueios preservados.

## Configuração futura para revisão (não aplicar agora)

- Anexar volume persistente montado exatamente em `/data`; sem isso o supervisor encerra com erro (não aceita `/tmp`, caminho relativo, symlink ou fallback).
- Variáveis runtime: `PORT` (fornecida pelo Railway, decimal 1–65535), `DB_PATH=/data/pega-raul-synthetic.sqlite3`, `API_KEY` (segredo forte, mínimo de 32 caracteres segundo validação da API), `WEB_PASSWORD_HASH` (hash Argon2id válido; não senha em texto), `APP_ORIGIN` (origem HTTPS exata, sem barra final). `PEGA_RAILWAY_EXPERIMENTAL=enable-explicitly` é uma barreira opt-in do supervisor, não uma autorização para publicar.
- Não configurar domínio público, não anexar dados/importar banco antigo, não setar feeds ou alertas, não executar `agente_mineracao`. Para teste hospedado privado, só seguir após autorização/revisão independente e segredos gerados fora desta preparação.
- O app cria apenas schema SQLite vazio no startup (`CREATE TABLE IF NOT EXISTS`), não aplica migrações versionadas: não existe framework/tabela de versão de migração. Evoluções futuras de esquema precisam ser tratadas como gap antes de upgrades.
- O Dockerfile original não foi modificado; `Dockerfile.railway-synthetic` é uma cópia opt-in que deve ser selecionada explicitamente. Sem config Railway/domínio, nada é publicado.

## Perfil explícito para túnel SSH HTTP local (não produção)

- Só habilita HTTP e cookie sem `Secure` quando **todos** estes valores são exatamente `enable-explicitly`: `PEGA_RAILWAY_EXPERIMENTAL`, `PEGA_SYNTHETIC_DATA_ONLY` e `PEGA_LOCAL_TUNNEL_TEST`. O supervisor também recusa nesse perfil DB_PATH sem `synthetic` no nome. Sem os três opt-ins, permanece obrigatório `APP_ORIGIN=https://...` e o cookie segue `Secure`.
- Configure `APP_ORIGIN` com a origem exata vista no navegador Android, por exemplo `http://localhost:8080` se essa for a porta local escolhida no ConnectBot. O host permitido é só `localhost` ou `127.0.0.1`; porta, quando usada, precisa coincidir exatamente. Host HTTP divergente é recusado. A checagem do Host é defesa em profundidade, não substitui isolamento de rede.
- A conexão HTTP deve existir somente dentro de um túnel SSH autenticado e encaminhado para `localhost` no Android; confirme a chave do host SSH e não exponha o forward em interfaces externas. No Railway, mantenha o serviço privado, sem domínio público/ingress público. O supervisor precisa escutar na interface interna do container (`0.0.0.0`) para o encaminhamento do serviço; isso **não** torna a instalação privada por si só.
- Este modo não foi implantado nem testado contra um serviço Railway; não use credenciais reais ou banco antigo. As flags e o nome do arquivo não provam que o conteúdo de uma base preexistente é sintético.

## Testes offline

Na raiz desta cópia, com as dependências de teste disponíveis: `PYTHONPATH=/tmp/pega-raul-gateway-deps:$PWD:$PWD/backend python -m pytest -q`. Dependências ausentes do ambiente podem ser colocadas somente em `/tmp`, sem tocar no sistema: `python -m pip install --target /tmp/pega-raul-gateway-deps --no-cache-dir --only-binary=:all: 'fastapi==0.115.6' 'argon2-cffi==23.1.0' 'slowapi==0.1.9' 'httpx==0.28.1' 'python-multipart==0.0.17' 'Pillow==12.1.0'`. Não instalar `requirements.txt` inteiro para estes testes: OCR pesado/opcional (OpenCV/Tesseract) não participa do gateway; evitar download enorme. Todos os testes usam SQLite/fixtures/ASGI loopback, sem feed, chamada externa ou serviço Railway.

## Verificação feita nesta cópia

- Suíte completa: **122 passed** (aproximadamente 11 s; avisos de depreciação de FastAPI/Starlette em Python 3.14). Inclui teste com gateway real em loopback verificando o Host correto e recusando Hosts divergentes. O túnel SSH e Railway ainda não foram testados.
- `tests/test_railway_synthetic.py`: **7 passed**; flags do túnel, DB_PATH sintético, prontidão loopback e minerador desabilitado.
- O gateway real e a lifespan da API foram testados com credenciais exclusivamente fictícias e banco sintético vazio. No túnel HTTP: login e proxy ranking funcionaram apenas com Origin/Host localhost exatos, cookie HttpOnly/SameSite=Strict sem Secure somente no opt-in de teste; origem adversária recebeu 403, Host divergente 421 e proxy sem sessão 401.
- No perfil HTTPS padrão: fluxo completo de login, sessão, proxy `/health`/ranking e logout passou; cookie traz Secure, HttpOnly e SameSite=Strict. A rota API foi in-process ASGI, não abriu listener externo nem buscou feeds.
- O arquivo preexistente `startup-synthetic.sqlite3` foi conferido e manteve as tabelas `analises`, `analises_ocr`, `alertas_enviados` e `denuncias`, todas com 0 registros; os testes de lifespan usaram DBs sintéticos temporários vazios. Dependências temporárias (~45 MB) ficaram em `/tmp`; nenhuma biblioteca de OCR foi baixada.
- Isto **não** valida Railway, tunelamento SSH real/Android, persistência de volume, geração de segredo, autenticação em rede nem implantação. Não houve deploy, push, mudança de Railway ou uso de dados/credenciais reais.
