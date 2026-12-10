# obsmap

[![CI](https://github.com/froizen/obsmap/actions/workflows/ci.yml/badge.svg)](https://github.com/froizen/obsmap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/froizen/obsmap)](https://github.com/froizen/obsmap/releases)
[![Licença](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue)](LICENSE)

**Mapa vivo da infraestrutura com ação a partir do alerta.** O painel mostra cada servidor com a
saúde vinda do Prometheus e/ou do Zabbix. Quando um nó fica vermelho, o operador roda um runbook
aprovado direto nele, e o painel confere sozinho se o nó voltou a verde. Tudo com RBAC, MFA,
aprovação em duas pessoas e auditoria encadeada por hash.

Software **self-hosted**: cada equipe roda na própria infra. Não é um serviço hospedado que
conecta em servidores de terceiros.

![Demonstração: web-02 cai, fica vermelho, o operador roda o runbook sugerido e o nó volta a verde](docs/img/obsmap-demo.gif)

*Gravado sozinho pelo CI a partir da demo real (acelerado 3x): o coletor do web-02 para, o alerta
dispara, o runbook roda por SSH com a saída ao vivo e o painel confere no Prometheus que o nó
voltou a verde.*

### Também no Kubernetes

O mesmo fluxo vale para workloads de um cluster: o painel lê o kube-state-metrics que o
Prometheus já coleta (nada instalado no cluster), o Deployment com problema fica amarelo, o
alerta sugere o runbook e o **rollout restart** vai pela API do cluster, com o equivalente em
kubectl na confirmação e na auditoria. Só três ações fixas (rollout restart, escalar, recriar
pod), nos namespaces liberados no inventário; nada de `kubectl` livre.

![Kubernetes: o checkout entra em CrashLoopBackOff, o alerta sugere o rollout restart e o workload volta a verde](docs/img/obsmap-k8s.gif)

*Também gravado pelo CI, no modo local com as fontes falsas. Como ligar:
[tutorial](docs/tutorial.md#kubernetes) e [segurança](docs/seguranca.md#kubernetes).*

## Por onde começar

| Quero... | Caminho | Precisa de |
|---|---|---|
| **Ver funcionando** | [Demo com Docker Compose](docs/tutorial.md#b-demo-com-docker-compose): Prometheus, nós com SSH e `node_exporter` reais | Docker |
| **Mostrar com os dados da minha empresa** | [Piloto no notebook](docs/producao.md#piloto-no-notebook-em-5-minutos): só leitura, lê o Prometheus que já existe e monta o inventário a partir dele | Docker e a URL do Prometheus |
| **Explorar sem Docker** | [Modo local](docs/tutorial.md#a-local-sem-docker) com Prometheus e Zabbix falsos que você controla | Python 3.12 |
| **Instalar de verdade** | [Produção](docs/producao.md): Docker Compose com HTTPS, ou systemd | uma VM Linux |

## O fluxo em 4 passos

1. **Alerta dispara.** O `node_exporter` de `web-02` cai, o Prometheus marca `up=0` e o alerta
   `InstanceDown` dispara.
2. **Nó fica vermelho.** O mapa atualiza sozinho e o cartão de `web-02` ganha o selo *runbook*.
3. **Runbook aprovado.** No painel do nó aparece *Reiniciar node_exporter*, sugerido porque o
   catálogo diz que ele resolve `InstanceDown`. O operador confirma, e o servidor valida papel,
   grupo, ação, risco e limites antes de abrir a conexão SSH.
4. **Nó volta a verde.** A saída do comando aparece ao vivo no painel do nó (só para quem pode
   executar). Depois de executar, o painel reconsulta a fonte de dados até o nó
   normalizar (ou até o prazo) e marca a execução como *voltou a verde* ou *não normalizou*.

| Mapa com o nó em alerta | Confirmação antes de executar |
|---|---|
| ![Mapa com web-02 fora do ar e o runbook sugerido no painel do nó](docs/img/mapa.png) | ![Diálogo de confirmação do runbook](docs/img/confirmar.png) |

![Lista de execuções com aprovação pendente e "voltou a verde"](docs/img/execucoes.png)

Antes de rodar, o painel mostra o **comando exato** que vai executar, montado no servidor. Quem
acompanha o nó vê o que rodou e o resultado; a saída fica só para quem pode executar.

A demo também sobe um [Zabbix completo](docs/tutorial.md#demo-com-zabbix-prometheus--zabbix-juntos)
com um arquivo a mais, com o painel lendo as duas fontes. O workflow manual **Vídeo da demo**
grava esse fluxo no CI, com legendas, a partir da demo real (`e2e/gravar_demo.py`; roteiro em
[docs/roteiro-video.md](docs/roteiro-video.md)), e um segundo vídeo com o mesmo fluxo num
workload Kubernetes (`e2e/gravar_k8s.py`).

## O que o obsmap é, e o que não é

**É** a tela de operação em cima do monitoramento que você já tem: onde está o problema, quem
está cuidando, o que fazer, e a prova de que foi feito. Lê o Prometheus e/ou o Zabbix
(consultas fixas, só leitura) e executa runbooks aprovados por SSH ou WinRM.

**Não é:**
- **coletor de métricas:** não instala agente nem guarda série temporal. Sem `node_exporter`,
  dá para trocar as consultas (ex.: "no ar" pelo blackbox_exporter,
  [consultas próprias](docs/tutorial.md#sem-node_exporter-consultas-próprias));
- **APM nem ferramenta de logs:** um alerta de APM aparece no nó se chegar ao Prometheus como
  regra; para logs, o painel do nó tem atalhos para o Grafana Explore/Loki, o Zabbix e a wiki;
- **análise de causa-raiz:** mostra todos os alertas ativos e as métricas do nó; o "porquê"
  continua no Grafana e nos logs;
- **terminal nem `kubectl` livre:** no Kubernetes, só três ações fixas (rollout restart,
  escalar, recriar pod), pela API, com as mesmas regras dos runbooks.

## Por que segurança é o centro do projeto

Um painel que executa comandos em servidores é, por definição, um alvo valioso. Os erros comuns
nesse tipo de ferramenta são previsíveis, e cada um tem uma resposta no código:

| Erro comum | Como o obsmap trata |
|---|---|
| Qualquer usuário logado executa qualquer coisa em qualquer servidor | RBAC por papel **e** por grupo de servidores **e** por runbook. Não existe comando livre: só runbooks do catálogo, com parâmetros tipados validados no servidor |
| O navegador manda IP ou host | O inventário é uma allowlist. O navegador manda só o *nome* do nó; endereço e credencial nunca saem do servidor |
| Senha de servidor digitada no navegador | Credenciais ficam no servidor (chave SSH ou certificado de curta duração). WinRM só por HTTPS |
| Sessão em cookie assinado, sem estado | Sessão no servidor (só o SHA-256 do token no banco). Logout, desativação e troca de papel invalidam de verdade |
| Admin define a senha das pessoas | Convite de uso único (24 h): a pessoa define a própria senha e cadastra o MFA. TOTP obrigatório para operador e admin. Ou SSO (OpenID Connect, com PKCE), com papel vindo dos grupos do provedor e negado por padrão |
| Confirmação de "comando perigoso" só no frontend | Política de risco no servidor. Risco alto exige aprovação de **outra pessoa**, inclusive para o admin |
| Log de auditoria editável e com segredos | Auditoria append-only com hash encadeado, arquivo 0600, segredos mascarados, saída dos comandos guardada só como hash. `obsmap verify-audit` detecta adulteração e truncamento |
| Throttle de login em memória | Rate limit persistente em SQLite, por usuário e por IP (vale para TOTP e convites) |
| SSH aceita qualquer chave de host | TOFU registrado; chave diferente derruba a conexão **antes** de enviar a credencial (teste com servidor asyncssh real) |
| Scripts e estilos inline, CDN externa | CSP `'self'` sem `unsafe-inline`, nenhum asset externo, DOM montado só com `textContent` |

Os 12 requisitos, onde cada um está no código e qual teste cobre: [docs/seguranca.md](docs/seguranca.md).

![Aba Usuários: convites, MFA, permissões e chaves SSH registradas](docs/img/usuarios.png)

## Observabilidade (dos servidores e do próprio painel)

- **Fontes de dados** atrás de uma interface `Datasource`: Prometheus (`/api/v1/query` e
  `/api/v1/alerts`) e Zabbix (API JSON-RPC). As duas podem rodar juntas, mescladas por nó: `up`
  pelo pior caso, métricas pelo maior valor, alertas somados. Se uma cai, o
  mapa continua com a outra e mostra o aviso de dado parcial.
- **Notificações do que só o obsmap sabe** (Telegram e webhook): pedido aguardando aprovação,
  runbook que falhou ou "não normalizou", e eventos de segurança (chave SSH trocada, login
  bloqueado, novo admin). Os alertas da infra continuam com o Alertmanager/Zabbix, e o link
  `#no=<nó>` nas mensagens deles abre o nó direto no painel.
  [Como configurar](docs/tutorial.md#notificações-telegram-e-webhook).
- **Kubernetes, só leitura:** Deployments, StatefulSets e DaemonSets no mapa, a partir do
  kube-state-metrics que o Prometheus já coleta (sem acesso novo ao cluster). O painel do
  workload mostra cada pod e cada container: CrashLoopBackOff, OOMKilled, restarts recentes,
  sidecar com erro, CPU e memória (com cAdvisor). O inventário lista os namespaces liberados e
  o grupo de cada um, para as permissões. [Como configurar](docs/tutorial.md#kubernetes).
- **Descobertos, não gerenciados:** o admin vê no mapa os alvos que o Prometheus coleta e o
  inventário não lista (o servidor novo que ninguém declarou), marca os que quer e recebe o
  trecho de YAML para colar no inventário. Descobrir serve para **mostrar**: para **agir**, o
  alvo continua precisando estar declarado, e o painel nunca escreve o inventário sozinho.
- **Kubernetes, ações:** rollout restart, escalar e recriar pod, pela API do cluster, com o
  runbook sugerido pelo alerta (`KubePodCrashLooping` sugere o restart) e verificação até o
  workload voltar a verde. ServiceAccount com RBAC mínimo por namespace, TLS verificado,
  aprovação e auditoria iguais às dos servidores; recriar pod confere o dono do pod na própria
  API. [Como configurar](docs/tutorial.md#ações-no-cluster-rollout-restart-escalar-recriar-pod).
- **O painel se observa:** métricas OpenTelemetry no formato Prometheus, traces OTLP, logs JSON
  com `trace_id` e SLOs com regras gravadas no Prometheus da demo. Detalhes em
  [docs/observabilidade.md](docs/observabilidade.md).

## Roadmap

- **Kubernetes, mais:** Jobs e CronJobs no mapa, desfazer rollout (`rollout undo`) e logs do
  pod no painel.
- **Saída ao vivo no WinRM** (hoje a execução Windows mostra a saída no fim) e runbooks Ansible.
- **Descobertos, não gerenciados, além do Prometheus:** hosts do Zabbix e namespaces
  Kubernetes fora do inventário.

## Arquitetura

```
 Prometheus ─┐
             ├─(consultas fixas, a cada N s)─> HealthService (cache) ─> /api/health ─> mapa
 Zabbix ─────┘          ▲                                                    │
                        │ verificação pós-execução                           │ nome do nó
                        │                                                    ▼
 servidores <─SSH (TOFU) / WinRM (HTTPS)── ExecutionManager <─ /api/runs (RBAC, risco, limites)
                                                 │
                                          audit.log (hash encadeado)
```

- **Inventário** (YAML): nós, grupos, tipo, distro e labels que ligam o nó ao Prometheus
  (`instance`) e ao Zabbix (`zabbix_host`).
- **Catálogo de runbooks** (YAML): comando com parâmetros tipados, SO, risco, alvos permitidos,
  alertas que o runbook resolve e verificação pós-execução.
- **Stack:** Python 3.12, FastAPI, SQLite, asyncssh, pywinrm, argon2, pyotp, OpenTelemetry.
  Frontend em JavaScript puro (módulos ES, sem framework e sem build), com ícones SVG próprios e
  tema claro/escuro.

## Rodar

**Comece pelo [tutorial](docs/tutorial.md).** Ele cobre três jeitos:

| Modo | Para quê | Comando principal |
|---|---|---|
| A. Local, sem Docker | Explorar a interface com Prometheus e Zabbix falsos que você controla | `python tools/fake_sources.py` + `obsmap serve` |
| B. Demo Docker | O fluxo completo com SSH e métricas reais | `cd deploy/demo && docker compose up -d --build` |
| C. Sua infra | Apontar para o seu Prometheus/Zabbix e seus servidores | `obsmap serve --ssl-certfile ... --ssl-keyfile ...` |

**Produção:** [docs/producao.md](docs/producao.md) traz a instalação com Docker Compose (imagem
publicada + Caddy com HTTPS) ou systemd (com isolamento), o backup (`obsmap backup`, com o
painel no ar) e a atualização. **Vai testar e dar retorno?** Comece pelo
[guia de teste](docs/guia-teste.md).

Início rápido (modo A):

```bash
python -m venv .venv && source .venv/Scripts/activate  # Linux/macOS: .venv/bin/activate
pip install -r requirements-dev.txt && pip install --no-deps -e .
cp examples/obsmap.env.local obsmap.env               # configuração lida sozinha pelo obsmap
obsmap create-user admin --role admin --groups '*' --actions '*'
python tools/fake_sources.py &                        # Prometheus + Zabbix falsos
obsmap serve                                          # http://localhost:8000
python tools/fake_ctl.py prometheus down web-02       # provoca um incidente
```

## Imagem pronta (GitHub Container Registry)

A cada commit na `main` que passa no CI, e a cada tag `vX.Y.Z`, o workflow `Imagem` publica
`ghcr.io/froizen/obsmap` (amd64 e arm64):

| Tag | Quando |
|---|---|
| `main`, `sha-<commit>` | commit na `main` aprovado pelo CI |
| `X.Y.Z`, `X.Y`, `latest` | tag de versão |

Junto com a imagem vão a **SBOM** (lista de pacotes, SPDX) e a **proveniência** do build
(de qual commit e workflow ela saiu). Para ver:

```bash
docker buildx imagetools inspect ghcr.io/froizen/obsmap:main --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/froizen/obsmap:main --format '{{ json .Provenance }}'
```

Com o repositório público, a imagem também é **assinada** (cosign keyless, sem chave
guardada). Para conferir que ela saiu deste repositório e deste workflow:

```bash
cosign verify ghcr.io/froizen/obsmap:main \
  --certificate-identity-regexp '^https://github.com/froizen/obsmap/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Para usar na demo sem build: `export OBSMAP_IMAGE=ghcr.io/froizen/obsmap:main`, depois
`docker compose pull painel && docker compose up -d` em `deploy/demo`.

## Comandos

| Comando | O que faz |
|---|---|
| `obsmap create-user NOME --role reader\|operator\|admin --groups a,b --actions x,y` | cria usuário (senha pedida no terminal) |
| `obsmap list-users` | lista usuários, papéis e permissões |
| `obsmap invite NOME` | gera link de convite de uso único (a pessoa define senha e MFA); reseta o acesso atual |
| `obsmap reset-totp NOME` | remove o TOTP e derruba as sessões do usuário |
| `obsmap verify-audit` | confere a cadeia de hash (sai com código 2 se adulterada) |
| `obsmap backup DESTINO` | copia banco e auditoria com o painel no ar, consistentes, e confere a cópia |
| `obsmap check-config` | valida inventário, ações e credenciais |
| `obsmap check-datasource` | consulta Prometheus/Zabbix uma vez e mostra o status de cada nó |
| `obsmap check-notify` | manda uma notificação de teste para cada canal configurado |
| `obsmap import-zabbix ARQUIVO [--hostgroup 'Infra/*'] [--strip-prefix 'Infra/']` | gera um inventário a partir dos hosts do Zabbix (só lê; você revisa) |
| `obsmap import-prometheus ARQUIVO [--job node] [--group-label team]` | gera um inventário a partir dos alvos do Prometheus (só lê; você revisa) |
| `obsmap serve [--ssl-certfile/--ssl-keyfile \| --behind-proxy]` | sobe o painel |

## Configuração (variáveis de ambiente)

As variáveis podem ir num arquivo **`obsmap.env`** na raiz (formato `CHAVE=valor`, lido
automaticamente; outro caminho com `obsmap --env-file ...`). Variável definida no ambiente vence
o arquivo. Exemplo comentado: `examples/obsmap.env.local`.

| Variável | Padrão | Para quê |
|---|---|---|
| `OBSMAP_DATA_DIR` | `data` | banco, auditoria, credenciais |
| `OBSMAP_INVENTORY` / `OBSMAP_ACTIONS` | `examples/*.yaml` | inventário e catálogo |
| `OBSMAP_CREDENTIALS` | `$OBSMAP_DATA_DIR/credentials.yaml` | onde estão as chaves |
| `OBSMAP_PUBLIC_URL` | `http://localhost:8000` | fora de localhost precisa ser `https://` |
| `OBSMAP_READ_ONLY` | `false` | modo só leitura: sem runbooks, sem credenciais, sem execução ([piloto](docs/producao.md#piloto-só-leitura)) |
| `OBSMAP_DISCOVERY` | `true` | alvos do Prometheus fora do inventário, só para admin ([descobertos](docs/tutorial.md#descobertos-não-gerenciados)) |
| `OBSMAP_BEHIND_PROXY` / `OBSMAP_FORWARDED_ALLOW_IPS` | `false` / `127.0.0.1` | proxy TLS na frente |
| `OBSMAP_PROMETHEUS_URL` | vazio (sem saúde) | ex.: `http://prometheus:9090` |
| `OBSMAP_PROMETHEUS_TOKEN_FILE` / `_CA_FILE` / `_VERIFY_TLS` | - / - / `true` | autenticação e TLS do Prometheus |
| `OBSMAP_PROMETHEUS_INSTANCE_LABEL` | `instance` | label que liga o alvo ao nó |
| `OBSMAP_PROMETHEUS_QUERY_UP` / `_CPU` / `_MEMORY` / `_DISK` | padrão para node_exporter e windows_exporter | PromQL próprio por métrica (ex.: `up` do blackbox_exporter, [sem instalar nada nos servidores](docs/tutorial.md#sem-node_exporter-consultas-próprias)) |
| `OBSMAP_PROMETHEUS_TIMEOUT` | `5` | segundos por consulta |
| `OBSMAP_ZABBIX_URL` | vazio | ex.: `https://zabbix.interno/zabbix`; sozinho ou junto com o Prometheus (mesclados por nó) |
| `OBSMAP_ZABBIX_TOKEN_FILE` | - | token de API (obrigatório; só por https, exceto localhost) |
| `OBSMAP_ZABBIX_CA_FILE` / `_VERIFY_TLS` / `_TIMEOUT` | - / `true` / `5` | TLS e tempo limite do Zabbix |
| `OBSMAP_ZABBIX_HOST_LABEL` | `zabbix_host` | label do inventário com o nome técnico do host |
| `OBSMAP_NOTIFY_TELEGRAM_TOKEN_FILE` / `_CHAT_ID` | - / - | bot do Telegram (token em arquivo) e chat/grupo |
| `OBSMAP_NOTIFY_WEBHOOK_URL_FILE` / `_SECRET_FILE` | - / - | webhook JSON (URL em arquivo) e assinatura HMAC opcional |
| `OBSMAP_NOTIFY_EVENTS` | `approval,run_failed,security` | o que notificar (também `run`) |
| `OBSMAP_HEALTH_INTERVAL` | `10` | segundos entre atualizações de saúde |
| `OBSMAP_WARN_CPU` / `_MEMORY` / `_DISK` | `90` | % para o nó ficar amarelo |
| `OBSMAP_METRICS_PORT` / `OBSMAP_METRICS_ADDR` | `0` (desligado) / `127.0.0.1` | `/metrics` do próprio painel |
| `OBSMAP_LOG_JSON` / `OBSMAP_LOG_LEVEL` | `true` / `INFO` | logs |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | vazio | liga a exportação de traces |
| `OBSMAP_MAX_TARGETS`, `OBSMAP_GLOBAL_CONCURRENCY`, `OBSMAP_USER_CONCURRENCY` | 10, 8, 2 | limites de execução |
| `OBSMAP_MAX_OUTPUT_BYTES`, `OBSMAP_DEFAULT_TIMEOUT`, `OBSMAP_MAX_TIMEOUT` | 65536, 60, 600 | limites de execução |
| `OBSMAP_SESSION_IDLE_MINUTES`, `OBSMAP_SESSION_ABSOLUTE_HOURS` | 30, 12 | sessões |
| `OBSMAP_OIDC_ISSUER` / `_CLIENT_ID` / `_CLIENT_SECRET_FILE` | vazio (SSO desligado) | login por SSO, OpenID Connect ([Keycloak, Entra ID](docs/tutorial.md#sso-keycloak-entra-id)) |
| `OBSMAP_SSO_MAPPINGS` | - | `sso.yaml`: grupos do provedor -> papel e permissões (obrigatório com SSO) |
| `OBSMAP_OIDC_NAME` / `_REDIRECT_URL` / `_SCOPES` | `SSO` / `$OBSMAP_PUBLIC_URL/api/auth/sso/callback` / `openid profile email` | botão, retorno e escopos |
| `OBSMAP_OIDC_USERNAME_CLAIM` / `_GROUPS_CLAIM` / `_TIMEOUT` | `preferred_username` / `groups` / `10` | claims do token |
| `OBSMAP_OIDC_MFA` / `_MFA_AMR` / `_MFA_ACR` | `totp` / `mfa,otp,hwk,...` / - | `totp`: TOTP do painel depois do SSO; `idp`: confia no MFA do provedor se o token provar |
| `OBSMAP_LOCAL_LOGIN` | `all` | `admin-only`: com SSO, senha só para admin e conta tela |
| `OBSMAP_DISPLAY_IDLE_HOURS`, `OBSMAP_DISPLAY_SESSION_DAYS` | 72, 30 | sessão da conta tela (TV do NOC) |

## Desenvolvimento

```bash
pytest
ruff check . && ruff format --check . && mypy
pre-commit install
```

O CI roda lint, mypy, testes e `pip-audit`, confere que a imagem roda como não-root e **sobe a
demo inteira**: verifica que o Prometheus coleta os nós e o painel, que o SSH com TOFU funciona e
que derrubar e reiniciar o coletor de um nó muda o `up` de 1 para 0 e de volta. Outro job sobe a
demo com Zabbix 7.0 e 8.0 e faz o mesmo com o agente Zabbix, lendo pela API com o token só
leitura.

**Testes no navegador (Playwright, pasta `e2e/`).** No CI, com a demo no ar, um navegador de
verdade faz o fluxo inteiro clicando na tela: login com cadastro do MFA, derruba o coletor do
web-02, espera o nó ficar vermelho, roda o runbook sugerido e confere o selo "voltou a verde" e
os eventos na auditoria. Também confere que o admin não aprova o próprio pedido de risco alto
(nem pela API) e que a interface navega sem nenhuma violação de CSP. Se falhar, o vídeo e o trace
da sessão ficam nos artefatos do CI (`e2e-navegador`). Para rodar contra a demo local:

```bash
pip install -r requirements-e2e.txt && python -m playwright install chromium
docker compose -f deploy/demo/docker-compose.yml exec -it painel obsmap create-user e2e --role admin --groups '*' --actions '*'
OBSMAP_E2E_URL=https://localhost:8443 OBSMAP_E2E_USER=e2e OBSMAP_E2E_PASSWORD=... pytest -c e2e/pytest.ini e2e
```

O usuário precisa ser novo (o teste cadastra o MFA dele).

## Estrutura

```
src/obsmap/
  config.py, envfile.py, db.py, audit.py   configuração, obsmap.env, SQLite, auditoria encadeada
  inventory.py, actions.py, credentials.py inventário, catálogo de runbooks, credenciais
  datasources/  base (interface), prometheus, zabbix, composite (as duas juntas)
  health.py                                cache, classificação de saúde e espera pós-execução
  kubernetes.py                            workloads, pods e containers do kube-state-metrics
  telemetry.py                             OpenTelemetry (métricas, traces, logs JSON)
  notify.py                                notificações (Telegram, webhook) a partir da auditoria
  security/     users (RBAC), sessions, totp, passwords, ratelimit, invites
  executor/     ssh (TOFU), winrm (HTTPS), kube (API do Kubernetes), manager (limites,
                aprovação, verificação)
  web/          FastAPI, middlewares, rotas, frontend estático
  cli.py
  zabbix_import.py, prometheus_import.py   `import-zabbix` e `import-prometheus` (inventário)
deploy/producao/ docker compose de produção (imagem publicada + Caddy); deploy/systemd/ unit
deploy/piloto/  docker compose do piloto no notebook (só leitura, Caddy em localhost)
deploy/demo/    docker compose: prometheus, nós Alpine (node_exporter + sshd), painel, caddy;
                docker-compose.zabbix.yml soma Zabbix (server, web, postgres) e agente nos nós
tools/          fake_sources.py (Prometheus + Zabbix falsos, API Kubernetes falsa em HTTPS) e
                fake_ctl.py (controle deles)
docs/           tutorial, produção, guia de teste, segurança, observabilidade, roteiro do vídeo
e2e/            testes no navegador (Playwright) contra a demo Docker
```

## Limitações conhecidas e próximos passos

- Execução em um nó por vez pela interface (a API já aceita vários alvos, com limite).
- O mapa recebe a saúde ao vivo (SSE) logo depois de cada consulta à fonte de dados; o tempo
  até o vermelho ainda depende do intervalo de coleta do Prometheus/Zabbix e do
  `OBSMAP_HEALTH_INTERVAL`.
- O Zabbix é testado no CI contra o Zabbix real da demo (7.0 LTS e 8.0); ainda falta rodar
  contra uma instalação de produção, com templates e permissões de verdade.
- Kubernetes: só Deployment, StatefulSet e DaemonSet (Jobs e pods soltos ainda não
  aparecem) e só três ações (rollout restart, escalar, recriar pod).
- Outras limitações e o que já tem mitigação: [docs/seguranca.md](docs/seguranca.md#limitações-conhecidas-para-resolver-depois).

## Contribuir, segurança e licença

- Retorno, bug ou ideia: abra uma issue. Para código, veja [CONTRIBUTING.md](CONTRIBUTING.md).
- **Vulnerabilidade:** não abra issue pública; siga o [SECURITY.md](SECURITY.md).
- Histórico de versões: [CHANGELOG.md](CHANGELOG.md).
- Licença: [Apache-2.0](LICENSE). Quem redistribuir o obsmap, ou um trabalho derivado, precisa
  manter a licença e o aviso do arquivo [NOTICE](NOTICE). A licença não dá direito de usar o
  nome "obsmap" (seção 6): um fork deve usar outro nome e não se apresentar como o projeto
  original.

## Autor

Criado e mantido por **Gabriel Martins** ([@froizen](https://github.com/froizen)).
