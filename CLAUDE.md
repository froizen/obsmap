# Mapa vivo de infraestrutura com ações de runbook (nome a definir)

Painel web em Python/FastAPI que mostra a infraestrutura num **mapa com saúde em tempo real**
(vinda da stack de observabilidade) e permite **executar runbooks** nos nós com problema,
com auditoria e controle de acesso sérios.

Fluxo que o produto precisa demonstrar: alerta dispara, o nó fica vermelho no mapa, o operador
seleciona o nó, roda um runbook aprovado, o nó volta a verde. Tudo auditado.

## Contexto e decisões já tomadas

- Dono do projeto: profissional de DevOps/SRE com 4+ anos, atua em observabilidade
  (Prometheus + Grafana; no trabalho, Zabbix + Grafana).
- Objetivo principal: **portfólio e aprendizado** (segurança + observabilidade). Dinheiro é um bônus incerto.
- Tempo: fins de semana. Trabalhar em 3 etapas de um fim de semana cada.
- Reescrever **do zero**. Existiu um projeto anterior (painel de execução remota feito para uma empresa
  real). Ele serviu só de referência de ideias. **Não copiar código, nomes, inventário nem textos dele**,
  e não usar nenhum dado de empresa real. Usar inventário de exemplo.
- Fonte de dados inicial: **Prometheus**, com demo reproduzível em docker-compose
  (prometheus + node_exporters). Zabbix vem depois, atrás de uma interface de "datasource".
- Stack: Python 3.12, FastAPI, asyncssh (Linux), pywinrm (Windows, WinRM sobre HTTPS por padrão),
  frontend leve sem framework pesado (decidir ao começar), OpenTelemetry.
- Fora de escopo por enquanto: terminal interativo (xterm.js), SaaS público multi-cliente,
  conexão a hosts que não estejam no inventário.
- Distribuição pretendida: software **self-hosted** que cada pessoa roda na própria infra. Nunca um serviço
  hospedado que conecta em servidores de terceiros (viraria proxy de ataque e alvo permanente).

## Requisitos de segurança (não negociáveis)

1. Só executar em alvos do inventário (allowlist). O navegador manda o nome do alvo, nunca IP ou host.
2. Papéis (RBAC): pelo menos leitor, operador e admin, com permissão por grupo de servidores e por runbook.
3. HTTPS obrigatório fora de localhost. WinRM em https por padrão. Cookies Secure, HttpOnly, SameSite=Strict.
4. Sessões **no servidor**, revogáveis (logout invalida de verdade). MFA TOTP para operadores e admins.
5. Rate limit de login **persistente** (não só em memória), por IP e por usuário.
6. Não pedir senha de servidor no navegador. Preferir chave ou certificado SSH de curta duração; se for
   inevitável, nunca gravar nem logar a senha.
7. Auditoria append-only com **encadeamento de hash** (detecta adulteração), arquivo 0600, sem segredos
   (mascarar valores sensíveis em comandos), consulta paginada (não ler o arquivo inteiro na memória).
8. Política de comandos de risco **validada no servidor**, não só no frontend. Runbooks de risco exigem
   aprovação de uma segunda pessoa.
9. Limites: concorrência global e por usuário, tamanho de saída, timeout, número de alvos por execução.
10. CSP sem `unsafe-inline`, sem CDN externa (fontes e scripts servidos localmente), demais cabeçalhos de segurança.
11. Dependências com versão fixada, scan de vulnerabilidades no CI, usuário não-root no container.
12. Chave de host SSH: TOFU registrado, mismatch recusa **antes** de enviar credencial.

## Lições do projeto anterior (falhas a não repetir)

- Qualquer usuário logado executava qualquer comando em qualquer servidor; qualquer um apagava
  comandos salvos de outro.
- Senha dos servidores digitada no navegador e trafegando pelo painel; padrão sem HTTPS.
- Sessão por cookie assinado sem estado: logout só limpa o cookie, cookie roubado vale até expirar.
- Auditoria em `.jsonl` editável, criada com permissão 644, comando completo gravado (vaza segredo inline).
- Histórico lia o arquivo de auditoria inteiro a cada requisição.
- Throttle de login só em memória (some a cada reinício).
- Confirmação de "comando destrutivo" só no frontend.
- WinRM em http por padrão (NTLM sem criptografia de transporte).

## Plano em etapas

### Etapa 1: base segura
- Estrutura do repositório, testes, CI, lint, pre-commit, container não-root.
- Modelo de usuários, papéis e permissões; sessões no servidor; TOTP.
- Auditoria com hash encadeado e verificador (`verify-audit`).
- Inventário de exemplo (YAML ou JSON) e carregamento com validação.
- Execução SSH e WinRM com limites, host key TOFU, cancelamento, sem senha em log.
- Mapa/lista no frontend consumindo o inventário.

### Etapa 2: observabilidade
- Interface `Datasource` e implementação Prometheus (API `/api/v1/query` e `/api/v1/alerts`).
- Mapeamento nó do inventário -> label `instance` do Prometheus; status (up), CPU, memória, disco, alertas ativos.
- Mapa vivo: cor e detalhe por nó, atualização por polling com cache ou SSE.
- Demo reproduzível: `docker compose up` sobe prometheus + node_exporters + painel.
- Instrumentar o próprio painel com OpenTelemetry (traces, métricas, logs estruturados) e documentar os SLOs.

### Etapa 3: ação a partir do alerta
- Runbooks em YAML: parâmetros tipados, alvos permitidos, nível de risco, aprovação, verificação pós-execução.
- Botão de executar runbook direto no nó em alerta; confirmação e auditoria.
- Verificação: depois do runbook, reconsultar o datasource e mostrar se o nó voltou a verde.
- Interface Zabbix (API JSON-RPC) como segunda fonte de dados.

## Critério de sucesso

- Vídeo de 2 minutos: alerta, nó vermelho, runbook, nó verde.
- Repositório que o dono consiga explicar com confiança em entrevista, com README e decisões de segurança documentadas.
- Duas ou três pessoas de TI testam e dão retorno. Isso decide se vale continuar como produto.

## Como trabalhar

- Commits pequenos e testes junto com cada funcionalidade. Rodar os testes antes de dizer que terminou.
- Perguntar antes de decisões que mudam o escopo. Escolher padrões sensatos nas demais.
- Responder em português do Brasil.