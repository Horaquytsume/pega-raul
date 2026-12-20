# Revisão de segurança: não implantar ainda

Esta branch contém alterações iniciais e testes locais. Não é uma autorização para produção ou para processar dados reais.

- Definir API_KEY como segredo aleatório forte com pelo menos 32 caracteres ASCII e ALLOWED_ORIGINS com as origens HTTPS exatas, separadas por vírgula, no painel da hospedagem. Nunca colocar a chave no Git, no JavaScript do navegador ou nesta documentação. Sem chave válida, a API não inicia.
- A interface ainda não autentica com a API protegida: é necessário implementar uma camada de autenticação real/proxy de servidor antes da publicação, sem expor a chave compartilhada ao navegador.
- SlowAPI usa memória local: executar apenas um processo e uma instância para limites compartilhados neste estágio; uma implantação distribuída precisa de armazenamento de limites compartilhado, ajuste confiável de proxy e mais testes. Limites em memória zeram ao reiniciar.
- O coletor de feeds não está pronto para execução automática segura: há risco de DNS rebinding entre a validação e a conexão. É necessário um transporte com conexão ao IP validado, limites de resposta e restrições de saída de rede.
- O armazenamento SQLite exige volume persistente e backups. O Render Free não oferece disco persistente; não há volume configurado no render.yaml. Os agentes não foram implantados.
- Autenticação e consentimento explícito não garantem conformidade com a LGPD. Rever retenção, acesso, finalidade, tratamento de dados pessoais, OCR e notificações antes de usar dados reais.
- A resolução DNS solicitada na análise é usada apenas para validação; os campos adicionais antigos de DNS não são calculados.
- /health e /api/health são públicos. Demais endpoints exigem X-API-Key; a documentação interativa está desativada.

Testes locais: instalar também pytest e httpx em ambiente de desenvolvimento, depois executar pytest -q tests. Tesseract e seu pacote de idioma são necessários para OCR. O teste de sintaxe e os testes automatizados não substituem teste de implantação e auditoria completa.
