# Armazenamento e backup do SQLite

## Estado atual e limites

Este documento registra requisitos e procedimentos para a preparação privada do Pega Raul; não significa que armazenamento durável, backups automáticos, cópias externas, retenção, criptografia ou implantação estejam configurados. Ainda não foi escolhida uma plataforma nem um plano/custo. Nenhum serviço de nuvem foi habilitado e nenhuma implantação foi feita.

O `render.yaml` aponta `DB_PATH` para `/app/data/analisador_links.db`, mas isso, por si só, não cria nem garante um disco persistente. O plano gratuito do Render não garante disco durável; os dados em disco efêmero podem se perder em reinícios ou novas implantações. Não use essa configuração como prova de persistência.

Antes de qualquer inicialização ou processo da aplicação, escolha/configure `DB_PATH` apontando para o arquivo dentro de um diretório **local, durável e garantido pelo provedor**, com sistema de arquivos apropriado para SQLite, locks e sincronização. O provedor ainda precisa ser selecionado e essa garantia precisa ser confirmada. Não presuma que um diretório dentro do contêiner seja durável.

Se `DB_PATH` não for definido, `backend/database.py` usa `analisador_links.db` relativo ao diretório de trabalho do processo. Evite esse padrão em hospedagem: configure previamente o mesmo caminho absoluto e estável em todos os processos. Não troque o caminho entre inicialização, API e minerador.

## Instâncias e escritores

Mantenha uma única instância da aplicação usando esse banco. A API (incluindo o gateway/API) e o minerador também gravam no SQLite: ambos devem apontar para o **mesmo arquivo no mesmo armazenamento local adequado**. Não use cópias independentes do banco, instâncias de aplicação em hosts diferentes ou armazenamento remoto/rede sem garantia explícita de compatibilidade com SQLite. Transações SQLite serializam escritores, mas gravações concorrentes ainda podem disputar locks e causar contenção; acompanhe erros e carga. O diretório do banco deve permanecer disponível para todos os processos autorizados.

## Inicialização do esquema

No diretório raiz do repositório, configure o caminho antes de executar o inicializador. Exemplo em shell POSIX:

```sh
DB_PATH="/caminho/local-duravel/analisador_links.db" python backend/database.py
```

O comando executa `init_db()` e cria as tabelas/índices ausentes; a saída confirma o caminho usado. Essa atribuição vale para essa invocação. Configure a mesma variável no ambiente de cada processo da aplicação (API e minerador) antes de iniciá-los. Não execute a inicialização contra um caminho diferente por engano.

## Criar um backup

O utilitário offline aceita exatamente os subcomandos `backup ORIGEM DESTINO` e `restore BACKUP DESTINO`. Para criar uma cópia, use caminhos substituídos pelos caminhos reais; o diretório de destino deve existir, ser privado e o arquivo de destino ainda não pode existir:

```sh
python scripts/backup_sqlite.py backup ORIGEM DESTINO
```

Exemplo de forma, sem indicar uma plataforma ou local real:

```sh
python scripts/backup_sqlite.py backup "/caminho/local-duravel/analisador_links.db" "/destino-privado/backup-AAAA-MM-DD.sqlite"
```

O destino não é sobrescrito. O script abre a origem em modo somente leitura, usa a API de backup do SQLite para produzir um snapshot e roda `PRAGMA integrity_check` na cópia. Ele prepara o arquivo temporário com permissão restrita e faz `fsync` do arquivo antes de publicá-lo sem sobrescrever um destino existente. Isso não configura agendamento nem cópia externa.

Se o banco estiver em modo WAL, use essa ferramenta em vez de copiar manualmente apenas o arquivo `.db`: a API de backup do SQLite produz o snapshot pelo próprio SQLite. Não copie, mova ou descarte arquivos `-wal`, `-shm` ou `-journal` separadamente como substituto de um backup coordenado. O utilitário rejeita links simbólicos e destinos já existentes ou com arquivos laterais conflitantes; mensagens de falha devem ser tratadas sem tentar contornar as verificações.

## Restaurar para um arquivo novo

A restauração sempre cria um **caminho novo**; o script não substitui um banco existente:

```sh
python scripts/backup_sqlite.py restore BACKUP DESTINO_NOVO
```

Use um destino inexistente em diretório privado e valide o arquivo restaurado antes de qualquer uso. A verificação de integridade do SQLite confirma consistência estrutural, mas não confirma que o backup é o mais recente, que pertence à instalação correta ou que os dados atendem às regras de negócio.

Restaurar para arquivo novo não é o mesmo que trocar o banco ativo. Para uma substituição manual planejada, primeiro pare **todos** os processos que podem acessar/gravar no arquivo (API/gateway, minerador e quaisquer outros), mantenha o banco original preservado e siga um procedimento de mudança revisado, com validação antes de retomar os serviços. Considere o conjunto de arquivos laterais SQLite (`-wal`, `-shm`, `-journal`): não os apague, renomeie ou misture manualmente sem um plano validado. Este documento não fornece comandos destrutivos de troca/remoção.

## Confidencialidade e acesso

Os backups gerados **não são criptografados**. O banco e suas cópias podem conter dados pessoais e informações sensíveis de análises/denúncias. Grave backups somente em um destino privado, sob controle do proprietário, acessível apenas ao proprietário e a pessoas/serviços explicitamente confiáveis. Restringir o arquivo do backup não protege um diretório de destino permissivo.

É necessário planejar e proteger independentemente do script: criptografia em repouso para o banco e as cópias; proteção do tráfego durante transferências; autenticação, autorização e controle de acesso aos diretórios e ao destino. O script de backup não implementa criptografia, transporte seguro, gestão de chaves nem políticas de acesso do provedor. Não coloque cópias em repositórios, diretórios públicos, dispositivos compartilhados ou destinos sem controles verificados.

## Pendências operacionais

- Escolher provedor/plano e confirmar disco local durável, compatibilidade com SQLite, acesso restrito e comportamento de persistência; nenhuma escolha ou custo está definido aqui.
- Definir e configurar a política de criptografia em repouso, tráfego e acesso independentemente do script.
- Configurar e testar cópias fora do servidor, frequência, retenção e alertas. Nada disso está automatizado ou habilitado atualmente.
- Fazer um teste de restauração controlado para um caminho novo, com dados sintéticos, e verificar atualidade e regras de negócio além do `integrity_check`.
- Repetir a validação no ambiente escolhido e revisar o procedimento de substituição antes de qualquer recuperação operacional.

A inspeção documental e os testes locais/sintéticos não equivalem a backup de produção nem a um teste de recuperação com dados reais. Não foram instalados serviços, habilitada nuvem, feito deploy ou usado dado real para este documento.
