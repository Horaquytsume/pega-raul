# Segurança e estado de prontidão

## Situação: não pronto para produção

A autenticação do gateway é uma camada de proteção, não uma aprovação para publicar o sistema. **Não habilite nem implante um serviço público ainda.** Permanecem pendentes, entre outros, a revisão operacional do minerador e sua política de saída de rede, uma estratégia comprovada de persistência e backup para o SQLite, configuração e validação do proxy reverso hospedado (incluindo IP de cliente e atributos de cookie), testes no ambiente hospedado e os demais itens da revisão de segurança anterior. O plano gratuito do Render não oferece disco persistente; `DB_PATH=/app/data/analisador_links.db` nesse plano não torna os dados duráveis.

Antes de uma implantação futura, fechar esses itens, fazer uma revisão independente e executar testes de ponta a ponta no domínio HTTPS e na configuração reais. Não exponha a API direta nem presuma que este arquivo de configuração sozinho torna o serviço implantável.

## Gateway, navegador e sessão

- `web_gateway.py` serve o frontend e os endpoints de autenticação na mesma origem e encaminha apenas rotas/métodos explicitamente permitidos para a API interna. O browser não escolhe o host de destino.
- `API_KEY` é adicionada pelo gateway ao encaminhamento interno; ela não deve ser enviada, embutida ou servida ao browser.
- A sessão é um token aleatório opaco. O processo conserva somente seu digest em memória; a sessão expira em oito horas. O cookie tem `HttpOnly`, `SameSite=Strict` e, em execução normal, `Secure`.
- O middleware exige um único `Origin` exatamente igual a `APP_ORIGIN` para métodos que alteram estado. Configure `APP_ORIGIN` como a origem HTTPS pública exata, sem caminho, query, fragmento ou barra final. Não contorne a verificação de origem.
- A inicialização falha de forma fechada se `APP_ORIGIN`, `WEB_PASSWORD_HASH` ou `API_KEY` forem ausentes ou inválidos. A rota de login limita tentativas por IP observado e também globalmente no processo (cinco tentativas por cliente em 15 minutos; cem no total por janela de 15 minutos). Esses contadores são voláteis e não compartilhados entre processos.

## Worker, réplica e proxy reverso

Execute **um worker e uma réplica**. O `Dockerfile` fixa `uvicorn --workers 1`; `numInstances: 1` está registrado no `render.yaml`. Não aumente nenhum desses números enquanto sessões e limitação de login forem mantidas em memória local: usuários poderiam cair em processos/instâncias com estados diferentes.

O gateway usa `request.client.host` e deliberadamente ignora `X-Forwarded-For` e outros cabeçalhos de IP controláveis pelo cliente. Atrás de um proxy reverso, esse endereço pode ser o IP do próprio proxy para todos os usuários. Nesse caso, o limite por cliente não distingue usuários e o limite global do processo continua sendo apenas uma defesa adicional. **Não passe a confiar cegamente em cabeçalhos encaminhados no aplicativo.** Configure o proxy hospedado para sobrescrever/tratar cabeçalhos de cliente somente a partir de proxies confiáveis e aplique nele limites de login e de API apropriados.

A limitação da API deve ser agregada no proxy reverso confiável, abrangendo as rotas públicas e os métodos necessários, com limites por cliente obtidos de forma segura e um limite global para proteger recursos. Não há hoje um limitador agregado de tráfego da API no gateway. Configure também limites de tamanho/tempo e proteção contra abuso no proxy; teste a configuração efetivamente hospedada antes de abrir acesso público.

## Segredos e configuração de autenticação

Defina os valores no armazenamento de segredos do host, nunca em `render.yaml`, código, Git, tickets ou logs. O arquivo Render contém apenas marcadores `sync: false`; eles são campos vazios para configuração manual, não credenciais nem autorização de implantação.

- `APP_ORIGIN`: origem literal HTTPS, por exemplo `https://app.example.com`, sem barra final ou caminho.
- `API_KEY`: segredo aleatório com no mínimo 32 caracteres ASCII imprimíveis. Gere-o em ambiente confiável e cadastre-o diretamente no gerenciador de segredos do host. Não reutilize chaves.
- `WEB_PASSWORD_HASH`: PHC de Argon2id aceito pelo gateway: memória de 65.536 a 262.144 KiB, iterações de 3 a 10, paralelismo de 2 a 8, salt de pelo menos 16 bytes e hash de pelo menos 32 bytes. Uma escolha compatível é 65.536 KiB, 3 iterações e paralelismo 4.

### Gerar o hash sem expor a senha

Em uma máquina confiável com Python e `argon2-cffi` instalados, execute o script abaixo. `getpass` solicita a senha sem ecoá-la e ela não aparece nos argumentos do processo ou no histórico do shell. Cole o hash resultante diretamente no campo secreto `WEB_PASSWORD_HASH` do host; não o salve no repositório, em arquivo de log, comando shell, captura de tela ou ticket. Não use um gerador web de hashes para uma senha real.

```python
from getpass import getpass
from argon2 import PasswordHasher

senha = getpass("Senha web (não será exibida): ")
confirmacao = getpass("Repita a senha: ")
if not senha or senha != confirmacao:
    raise SystemExit("Senhas vazias ou diferentes; nenhum hash gerado.")
h = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
print(h.hash(senha))
del senha, confirmacao
```

`argon2-cffi` já é dependência do projeto. Execute esse código interativamente em Python confiável; não passe a senha na linha de comando, variável de ambiente, notebook compartilhado ou arquivo. A saída é o hash — também é sensível e deve ser copiada diretamente para o cofre de segredos, sem redirecionamento ou registro de terminal. Se o aparelho disponível não oferece um ambiente Python local confiável, não substitua isso por um site de terceiros: gere o hash em um ambiente confiável com prompt interativo antes de configurar a hospedagem.

## Execução isolada do minerador (sem deploy nesta alteração)

- A fonte operacional padrão é `https://api.tweetfeed.live/v1/blocklist/urls.txt`; seus [termos](https://tweetfeed.live/tos/) declaram os dados CC0 e alertam que os indicadores não são verificados. Não os apresente como comprovadamente maliciosos apenas por constarem no feed. `MINER_FEEDS`, quando definido, exige HTTPS público; a API genérica de feed aceita HTTP para testes controlados. O host do feed continua sujeito à validação SSRF, DNS e conexão fixada.
- O minerador não acessa nem consulta DNS das URLs coletadas: elas são apenas verificadas sintaticamente e analisadas offline. Isso **não confirma que seus endereços DNS sejam públicos nem que sejam seguros**; antes de qualquer acesso futuro, é obrigatória nova validação SSRF completa. Feeds sem URLs válidas são tratados conservadoramente como falha, inclusive se estiverem legitimamente vazios. Com `--once`, falhas retornam código não zero; no modo contínuo o processo registra mensagem sanitizada e tenta novamente após o intervalo. Uma rodada com vários feeds pode salvar resultados parciais antes de sinalizar falha.
- Rode o minerador em processo/serviço separado do gateway web, com **uma única instância e um worker**; não o acople a cada worker web nem inicie cópias concorrentes. Para uma execução manual única, use `PYTHONPATH=backend python backend/agente_mineracao.py --once`. Para ciclos contínuos, o supervisor deve manter exatamente uma instância isolada e usar o intervalo configurado, sem duplicar o processo.
- Configure `DB_PATH` apontando para armazenamento persistente e durável. O gateway e esse único minerador precisam usar o **mesmo arquivo SQLite no mesmo disco confiável**, com permissões restritas, backup e recuperação testados. Não use discos efêmeros, cópias separadas, compartilhamento de rede não validado nem hosts com arquivos locais divergentes. Hospedagem compartilhada só é aceitável se garantir esse mesmo disco e acesso SQLite confiável aos dois processos.
- Separar processos não valida concorrência, bloqueios SQLite, permissões, ciclo de vida do supervisor ou persistência no host. Revalidar a arquitetura, backups, limites e política de saída em ambiente real, com revisão independente, antes de produção. Estas instruções não iniciaram serviço nem autorizam deploy.

## Persistência e pendências operacionais

- Render Free não inclui disco persistente. Sem armazenamento durável, banco SQLite pode desaparecer em reinício, redeploy ou substituição da instância. É necessário escolher, configurar e testar armazenamento persistente/backup e recuperação antes de armazenar dados reais.
- O minerador conecta a um IP público validado sem nova resolução, recusa redirecionamentos e proxies do ambiente, verifica o certificado TLS pelo nome original e limita tamanho e leitura do feed. A fonte CC0 operacional padrão é `https://api.tweetfeed.live/v1/blocklist/urls.txt`; o endereço do feed não foi consultado durante esta preparação. Os testes são locais/sintéticos e não acessam a rede externa. A resolução DNS é executada em subprocesso com prazo: consultas que travam são encerradas e recolhidas antes de liberar a vaga. O limite de quatro consultas concorrentes vale apenas por processo; use uma única instância e worker ou aplique coordenação externa. A criação do subprocesso pelo sistema não tem limite de tempo garantido; monitore a disponibilidade em produção. O tempo total não é um limite rígido para todas as fases de leitura de cabeçalhos HTTP; aplique política de saída de rede e limites externos antes de produção. Revise e valide a operação real; não trate o minerador como pronto para exposição.
- Ainda faltam a validação no proxy reverso real, verificação de IP confiável, confirmação de `Secure` cookie por HTTPS no domínio real, limites agregados e testes hospedados de login, logout, sessão, origem, erros e API.
- Revise também os demais riscos e requisitos operacionais anteriores; não considere esta lista exaustiva nem interprete testes unitários como aprovação para produção.
