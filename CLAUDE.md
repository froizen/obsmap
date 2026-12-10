# obsmap: mapa vivo de infraestrutura com ações de runbook

Painel web em Python/FastAPI que mostra a infraestrutura num **mapa com saúde em tempo real**
(vinda da stack de observabilidade) e permite **executar runbooks** nos nós com problema,
com auditoria e controle de acesso sérios.

Fluxo que o produto precisa demonstrar: alerta dispara, o nó fica vermelho no mapa, o operador
seleciona o nó, roda um runbook aprovado, o nó volta a verde. Tudo auditado.

## Contexto e decisões já tomadas

- Projeto aberto, com foco em aprendizado e em boas práticas de segurança e observabilidade.
- Código escrito do zero. Não usar código, nomes, inventário nem dados de nenhuma empresa real:
  exemplos, demo e testes usam inventário fictício (`exemplo.com`, `.interno`, `web-01`...).
- Fontes de dados: **Prometheus** e **Zabbix**, atrás de uma interface `Datasource`, com demo
  reproduzível em docker-compose.
- Stack: Python 3.12, FastAPI, asyncssh (Linux), pywinrm (Windows, WinRM sobre HTTPS por padrão),
  frontend em JavaScript puro (sem framework nem build), OpenTelemetry.
- Fora de escopo por enquanto: terminal interativo (xterm.js), SaaS público multi-cliente,
  conexão a hosts que não estejam no inventário.
- Distribuição: software **self-hosted** que cada pessoa roda na própria infra. Nunca um serviço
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

## Falhas comuns que o projeto evita

Erros típicos de painéis de execução remota; cada um tem resposta nos requisitos acima.

- Qualquer usuário logado executa qualquer comando em qualquer servidor, ou apaga o que é de outro.
- Senha de servidor digitada no navegador e trafegando pelo painel; padrão sem HTTPS.
- Sessão por cookie assinado sem estado: logout só limpa o cookie, cookie roubado vale até expirar.
- Auditoria em arquivo editável, legível por todos, com o comando completo (vaza segredo inline).
- Histórico que lê o arquivo de auditoria inteiro a cada requisição.
- Throttle de login só em memória (some a cada reinício).
- Confirmação de "comando destrutivo" só no frontend.
- WinRM em http por padrão (NTLM sem criptografia de transporte).

## Etapas

Concluídas (detalhes no CHANGELOG):

1. **Base segura:** usuários, papéis, sessões no servidor, TOTP, auditoria encadeada
   (`verify-audit`), inventário validado, execução SSH/WinRM com limites e TOFU, CI e container
   não-root.
2. **Observabilidade:** `Datasource` Prometheus, mapa vivo (SSE), demo em docker-compose,
   o próprio painel instrumentado com OpenTelemetry e SLOs documentados.
3. **Ação a partir do alerta:** runbooks em YAML (parâmetros tipados, risco, aprovação,
   verificação pós-execução), runbook sugerido pelo alerta, Zabbix como segunda fonte.

Depois: modo só leitura e piloto no notebook, imports de inventário (Zabbix e Prometheus),
"estou vendo" e manutenção, atalhos, comando visível antes de executar. Kubernetes: leitura
pelo kube-state-metrics e ações fixas pela API (rollout restart, escalar, recriar pod). Descobertos, não gerenciados
(alvos do Prometheus fora do inventário, com trecho de YAML para promover).

Depois: saída ao vivo das execuções SSH (SSE, só para quem vê a saída).

Depois: SSO por OpenID Connect (PKCE, papel pelo `sso.yaml`, MFA `totp` ou `idp`,
`OBSMAP_LOCAL_LOGIN=admin-only`).

Depois: saída ao vivo no WinRM (ciclos de Receive, stderr CLIXML em texto, cancelar encerra
o comando no Windows).

Próxima: escolher no roadmap do README (Kubernetes além disso, descobertos no Zabbix e
em namespaces Kubernetes, runbooks Ansible).

## Critério de sucesso

- Vídeo curto do fluxo: alerta, nó vermelho, runbook, nó verde (workflow "Vídeo da demo").
- Repositório fácil de explicar, com README e decisões de segurança documentadas.
- Pessoas de TI testam e dão retorno; isso orienta o que vem depois.

## Como trabalhar

- Commits pequenos e testes junto com cada funcionalidade. Rodar os testes antes de dizer que terminou.
- Perguntar antes de decisões que mudam o escopo. Escolher padrões sensatos nas demais.
- Responder em português do Brasil.
