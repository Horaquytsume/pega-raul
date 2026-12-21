# Bot isolado — preparação local, visitas bloqueadas

Este pacote **não visita sites** e não está integrado ao app. A fronteira do worker
recusa toda chamada; flags, variáveis de ambiente, parâmetros ou atestações declaradas
pelo chamador nunca habilitam navegação. Não há browser, cliente HTTP, resolução DNS,
subprocesso ou lógica de egress no pacote. O código de análise recebe apenas texto
local e fixtures sintéticas `.invalid`; não faz fetch nem interpreta HTML.

## Para sair do bloqueio (fora deste pacote)

1. Provisionar um serviço/tarefa em microVM isolada, descartável e separada do app e
   do host de dados; browser atualizado com sandbox ativa, sem `--no-sandbox`, sem
   credenciais, sockets/volumes do host, banco, segredos ou acesso à API.
2. Provar no firewall/hipervisor externo uma política deny-by-default. Bloquear IPv4
   e IPv6 privados, loopback, link-local, multicast, reservados, metadata e rede de
   controle; sem rota direta. Permitir, se aprovado, somente proxy de egress fixo.
   Bloquear DNS direto, DoH/DoT, UDP/QUIC e rotas de bypass.
3. No proxy, controlar DNS, rejeitar respostas mistas/não públicas, fixar IP validado
   sem segunda resolução, e repetir verificações em cada redirect, subrecurso e
   conexão. Aplicar limites de CPU, memória, processos, disco, tempo, tráfego,
   concorrência e tamanho de resposta fora do browser.
4. Demonstrar as regras numa infraestrutura real revisada independentemente, com
   laboratório controlado e testes de destinos locais/privados, IPv4/IPv6,
   redirecionamentos, DNS rebinding, subrecursos e falha do proxy. Verificar também
   descarte da VM e ausência de vazamento/segredos. Uma variável, log, flag de browser,
   teste unitário ou arquivo de configuração isolado não é prova.
5. Só após revisão/aprovação, implementar o worker dentro desse serviço externo e
   validar a política em cada execução. Falha de qualquer verificação deve continuar
   bloqueando. Não habilitar por alteração de env nem ligar este pacote ao app.

Os testes deste pacote são exclusivamente offline e sintéticos. Eles cobrem a recusa
local e a análise heurística de texto, não provam isolamento, egress nem segurança de
uma futura infraestrutura. Ausência de sinal textual não significa site seguro.
