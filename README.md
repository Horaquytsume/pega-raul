# Pega Raul — Ecossistema Antifraude

Sistema para análise de links, leitura de imagens com OCR, denúncias e uma interface web. **O projeto ainda não está pronto para produção**; veja os bloqueios em [SEGURANCA.md](SEGURANCA.md) antes de disponibilizá-lo na internet.

## Arquitetura web atual

O `web_gateway.py` serve os arquivos de `frontend/` e a API web sob a **mesma origem HTTPS**. A interface autentica em `/auth/login`; as chamadas permitidas passam por `/web/api/...` para a API interna. O navegador recebe apenas um cookie de sessão opaco — nunca recebe a `API_KEY`. O gateway restringe métodos, caminhos e parâmetros encaminhados.

Não publique o frontend separadamente nem exponha a API interna diretamente; a interface usa as rotas relativas do gateway na mesma origem. O comando padrão do `Dockerfile` inicia o gateway com **um worker**. Sessões e limites de tentativas de login ficam em memória no processo; a implantação deve ter **uma única réplica** também.

## Primeira versão útil sem worker de navegação

A primeira função operacional é a análise **textual/offline** de URLs: o gateway exige login, chama a API real por uma lista de rotas permitidas, e grava o resultado no SQLite. O painel lê o ranking salvo. O analisador não abre nem busca a URL enviada; a resolução DNS também é opcional e vem desativada por padrão. Portanto essa função não depende do worker isolado de navegação (que permanece bloqueado) e não prova, sozinha, que um endereço é fraude ou seguro.

Para iniciar a aplicação, configure `APP_ORIGIN`, `WEB_PASSWORD_HASH` e `API_KEY` no ambiente seguro do host e rode `uvicorn web_gateway:app --app-dir . --host 0.0.0.0 --port 8000 --workers 1` (ou use o `Dockerfile`, que inicia essa mesma entrada). Em produção, sirva-a apenas sob HTTPS. Monte armazenamento persistente em `/app/data` e mantenha `DB_PATH` apontado para o banco real existente; o início cria tabelas ausentes sem apagar os registros existentes. A implantação deste código não foi feita. Os testes e o teste HTTP local usam bancos temporários sintéticos separados e não abrem nem substituem o banco de produção.

## Minerador de feeds

O minerador usa por padrão a fonte HTTPS CC0 definida em `backend/agente_mineracao.py`; feeds operacionais personalizados em `MINER_FEEDS` também precisam ser HTTPS. O esquema HTTP continua disponível na API genérica de feed para testes controlados, sem liberar destinos privados/loopback. Para execução e persistência, use um único processo/worker separado do gateway e `DB_PATH` em armazenamento durável compartilhado no mesmo disco confiável; consulte [SEGURANCA.md](SEGURANCA.md). As alterações e os testes não iniciam serviço nem fazem deploy. O projeto segue bloqueado para produção até revalidação operacional e independente.

## Configuração de autenticação

Configure estes valores **no gerenciador de variáveis/segredos do host**, não no Git nem em imagens ou logs:

- `APP_ORIGIN`: origem pública exata, por exemplo `https://app.example.com` — HTTPS, sem caminho nem barra final.
- `WEB_PASSWORD_HASH`: hash Argon2id forte da senha de acesso. O serviço falha ao iniciar se estiver ausente ou inválido.
- `API_KEY`: chave aleatória com pelo menos 32 caracteres ASCII imprimíveis. Ela fica apenas no servidor.

O guia [SEGURANCA.md](SEGURANCA.md) traz um método interativo para gerar o hash sem colocar a senha em argumentos, histórico do shell ou código. Não grave a senha em texto puro; trate o próprio hash e a chave como segredos. `render.yaml` contém somente marcadores `sync: false`, sem valores secretos.

Em execução normal, o cookie de sessão é `HttpOnly`, `SameSite=Strict` e `Secure`, com validade de oito horas. Requisições de escrita precisam enviar o `Origin` exato configurado. O gateway limita tentativas de login localmente. A API vê os pedidos encaminhados como vindos do mesmo cliente interno, então seus limites são agregados, não por navegador. A configuração do proxy reverso confiável ainda precisa ser validada.

## Desenvolvimento e testes

Instale as dependências com `python -m pip install -r requirements.txt`. Os testes do gateway podem ser executados com `pytest`. O modo de teste dos testes automatizados desativa `Secure` deliberadamente para o cliente de teste; isso não é configuração de produção.

Para qualquer teste manual pelo navegador, use uma origem HTTPS local e configure `APP_ORIGIN` para corresponder exatamente a ela. Não use HTTP, `APP_ORIGIN` fictício ou o modo de teste como atalho para publicar o serviço.

## Estado de implantação

O `render.yaml` registra a configuração existente como referência; **este repositório não está sendo implantado por estas alterações**. Ainda não habilite serviço nem trate a configuração como pronta para produção. Em particular, o plano gratuito do Render não fornece disco persistente: o SQLite pode ser perdido em reinicializações/redeploys. Consulte a lista completa de pendências e os controles necessários em [SEGURANCA.md](SEGURANCA.md).
