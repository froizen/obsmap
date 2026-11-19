# mapainfra (nome provisório)

Painel **self-hosted** que mostra a infraestrutura num **mapa com saúde em tempo real** (vinda do
Prometheus) e permite executar ações pré-aprovadas nos nós, com auditoria encadeada por hash,
RBAC e MFA.

Status:
- **Etapa 1 (base segura)**: concluída.
- **Etapa 2 (observabilidade)**: concluída. Mapa vivo via Prometheus, demo em Docker Compose e
  painel instrumentado com OpenTelemetry.
- **Etapa 3 (ação a partir do alerta)**: a fazer. Runbooks completos, verificação pós-execução
  e Zabbix.

**Comece pelo [tutorial](docs/tutorial.md).** Ele cobre o modo local sem Docker, a demo com
Docker e o uso na sua infra.

## Como funciona

```
 Prometheus ──(PromQL fixo, a cada N s)──> HealthService (cache) ──> /api/health ──> mapa (navegador)
                                                                                      │
 servidores <──SSH (TOFU) / WinRM (HTTPS)── ExecutionManager <── /api/runs ───────────┘
                                                │
                                         audit.log (hash encadeado)
```

- O **inventário** é a allowlist. O navegador só envia o *nome* do nó; endereço e credencial
  ficam no servidor. `labels.instance` liga o nó ao alvo no Prometheus.
- O **catálogo de ações** define comandos com parâmetros tipados. Não existe "comando livre".
  Risco `high` exige a aprovação de **outra pessoa**.
- O painel é observado pela mesma stack: métricas OTel no formato Prometheus, traces OTLP e
  logs JSON com `trace_id`. Os SLOs estão em [docs/observabilidade.md](docs/observabilidade.md).

## Início rápido

```bash
python -m venv .venv && source .venv/Scripts/activate  # Linux/macOS: .venv/bin/activate
pip install -r requirements-dev.txt && pip install --no-deps -e .
mapainfra create-user admin --role admin --groups '*' --actions '*'
python tools/fake_prometheus.py &                     # Prometheus falso para desenvolvimento
MAPA_PROMETHEUS_URL=http://127.0.0.1:9099 mapainfra serve   # http://localhost:8000
```

Demo completa: `cd deploy/demo && docker compose up -d --build` e depois **https://localhost:8443**.

## Comandos

| Comando | O que faz |
|---|---|
| `mapainfra create-user NOME --role reader\|operator\|admin --groups a,b --actions x,y` | cria usuário (senha pedida no terminal) |
| `mapainfra list-users` | lista usuários, papéis e permissões |
| `mapainfra reset-totp NOME` | remove o TOTP e derruba as sessões do usuário |
| `mapainfra verify-audit` | confere a cadeia de hash (sai com código 2 se adulterada) |
| `mapainfra check-config` | valida inventário, ações e credenciais |
| `mapainfra serve [--ssl-certfile/--ssl-keyfile \| --behind-proxy]` | sobe o painel |

## Configuração (variáveis de ambiente)

| Variável | Padrão | Para quê |
|---|---|---|
| `MAPA_DATA_DIR` | `data` | banco, auditoria, credenciais |
| `MAPA_INVENTORY` / `MAPA_ACTIONS` | `examples/*.yaml` | inventário e catálogo |
| `MAPA_CREDENTIALS` | `$MAPA_DATA_DIR/credentials.yaml` | onde estão as chaves |
| `MAPA_PUBLIC_URL` | `http://localhost:8000` | fora de localhost precisa ser `https://` |
| `MAPA_BEHIND_PROXY` / `MAPA_FORWARDED_ALLOW_IPS` | `false` / `127.0.0.1` | proxy TLS na frente |
| `MAPA_PROMETHEUS_URL` | vazio (sem saúde) | ex.: `http://prometheus:9090` |
| `MAPA_PROMETHEUS_TOKEN_FILE` / `_CA_FILE` / `_VERIFY_TLS` | - / - / `true` | autenticação e TLS do Prometheus |
| `MAPA_PROMETHEUS_INSTANCE_LABEL` | `instance` | label que liga o alvo ao nó |
| `MAPA_PROMETHEUS_TIMEOUT` | `5` | segundos por consulta |
| `MAPA_HEALTH_INTERVAL` | `10` | segundos entre atualizações de saúde |
| `MAPA_WARN_CPU` / `_MEMORY` / `_DISK` | `90` | % para o nó ficar amarelo |
| `MAPA_METRICS_PORT` / `MAPA_METRICS_ADDR` | `0` (desligado) / `127.0.0.1` | `/metrics` do próprio painel |
| `MAPA_LOG_JSON` / `MAPA_LOG_LEVEL` | `true` / `INFO` | logs |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | vazio | liga a exportação de traces |
| `MAPA_MAX_TARGETS`, `MAPA_GLOBAL_CONCURRENCY`, `MAPA_USER_CONCURRENCY` | 10, 8, 2 | limites de execução |
| `MAPA_MAX_OUTPUT_BYTES`, `MAPA_DEFAULT_TIMEOUT`, `MAPA_MAX_TIMEOUT` | 65536, 60, 600 | limites de execução |
| `MAPA_SESSION_IDLE_MINUTES`, `MAPA_SESSION_ABSOLUTE_HOURS` | 30, 12 | sessões |

## Desenvolvimento

```bash
pytest
ruff check . && ruff format --check . && mypy
pre-commit install
```

O CI roda lint, mypy, testes e `pip-audit`, confere que a imagem roda como não-root e **sobe a
demo inteira**, verificando que o Prometheus coleta os nós e o próprio painel.

## Estrutura

```
src/mapainfra/
  config.py, db.py, audit.py            configuração, SQLite, auditoria encadeada
  inventory.py, actions.py, credentials.py
  datasources/  base (interface), prometheus
  health.py                             cache e classificação de saúde
  telemetry.py                          OpenTelemetry (métricas, traces, logs JSON)
  security/     users (RBAC), sessions, totp, passwords, ratelimit
  executor/     ssh (TOFU), winrm (HTTPS), manager (limites, aprovação, cancelamento)
  web/          FastAPI, middlewares, rotas, frontend estático
  cli.py
deploy/demo/    docker compose: prometheus, node_exporters, painel, caddy
tools/          fake_prometheus.py (desenvolvimento sem Docker)
docs/           tutorial, segurança, observabilidade
```

Decisões de segurança: [docs/seguranca.md](docs/seguranca.md).
