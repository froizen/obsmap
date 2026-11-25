# obsmap

Painel **self-hosted** que mostra a infraestrutura num **mapa com saúde em tempo real** (vinda do
Prometheus ou do Zabbix) e permite executar ações pré-aprovadas nos nós, com auditoria encadeada por hash,
RBAC e MFA.

Status:
- **Etapa 1 (base segura)**: concluída.
- **Etapa 2 (observabilidade)**: concluída. Mapa vivo via Prometheus, demo em Docker Compose e
  painel instrumentado com OpenTelemetry.
- **Etapa 3 (ação a partir do alerta)**: concluída. Runbooks com alvos permitidos, alertas que
  resolvem e verificação pós-execução (o painel reconsulta a fonte até o nó voltar a verde),
  runbook sugerido direto no nó em alerta e Zabbix (API JSON-RPC) como segunda fonte de dados.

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
cp examples/obsmap.env.local obsmap.env               # configuração lida sozinha pelo obsmap
obsmap create-user admin --role admin --groups '*' --actions '*'
python tools/fake_sources.py &                        # Prometheus + Zabbix falsos
obsmap serve                                          # http://localhost:8000
```

Demo completa: `cd deploy/demo && docker compose up -d --build` e depois **https://localhost:8443**.
Os nós da demo têm SSH de verdade (chaves geradas na hora), então os runbooks executam: derrube o
coletor de um nó e recupere pelo painel (roteiro no [tutorial](docs/tutorial.md#b-demo-com-docker-compose)).

## Comandos

| Comando | O que faz |
|---|---|
| `obsmap create-user NOME --role reader\|operator\|admin --groups a,b --actions x,y` | cria usuário (senha pedida no terminal) |
| `obsmap list-users` | lista usuários, papéis e permissões |
| `obsmap invite NOME` | gera link de convite de uso único (a pessoa define senha e MFA); reseta o acesso atual |
| `obsmap reset-totp NOME` | remove o TOTP e derruba as sessões do usuário |
| `obsmap verify-audit` | confere a cadeia de hash (sai com código 2 se adulterada) |
| `obsmap check-config` | valida inventário, ações e credenciais |
| `obsmap check-datasource` | consulta Prometheus/Zabbix uma vez e mostra o status de cada nó |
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
| `OBSMAP_BEHIND_PROXY` / `OBSMAP_FORWARDED_ALLOW_IPS` | `false` / `127.0.0.1` | proxy TLS na frente |
| `OBSMAP_PROMETHEUS_URL` | vazio (sem saúde) | ex.: `http://prometheus:9090` |
| `OBSMAP_PROMETHEUS_TOKEN_FILE` / `_CA_FILE` / `_VERIFY_TLS` | - / - / `true` | autenticação e TLS do Prometheus |
| `OBSMAP_PROMETHEUS_INSTANCE_LABEL` | `instance` | label que liga o alvo ao nó |
| `OBSMAP_PROMETHEUS_TIMEOUT` | `5` | segundos por consulta |
| `OBSMAP_ZABBIX_URL` | vazio | ex.: `https://zabbix.interno/zabbix`; sozinho ou junto com o Prometheus (mesclados por nó) |
| `OBSMAP_ZABBIX_TOKEN_FILE` | - | token de API (obrigatório; só por https, exceto localhost) |
| `OBSMAP_ZABBIX_CA_FILE` / `_VERIFY_TLS` / `_TIMEOUT` | - / `true` / `5` | TLS e tempo limite do Zabbix |
| `OBSMAP_ZABBIX_HOST_LABEL` | `zabbix_host` | label do inventário com o nome técnico do host |
| `OBSMAP_HEALTH_INTERVAL` | `10` | segundos entre atualizações de saúde |
| `OBSMAP_WARN_CPU` / `_MEMORY` / `_DISK` | `90` | % para o nó ficar amarelo |
| `OBSMAP_METRICS_PORT` / `OBSMAP_METRICS_ADDR` | `0` (desligado) / `127.0.0.1` | `/metrics` do próprio painel |
| `OBSMAP_LOG_JSON` / `OBSMAP_LOG_LEVEL` | `true` / `INFO` | logs |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | vazio | liga a exportação de traces |
| `OBSMAP_MAX_TARGETS`, `OBSMAP_GLOBAL_CONCURRENCY`, `OBSMAP_USER_CONCURRENCY` | 10, 8, 2 | limites de execução |
| `OBSMAP_MAX_OUTPUT_BYTES`, `OBSMAP_DEFAULT_TIMEOUT`, `OBSMAP_MAX_TIMEOUT` | 65536, 60, 600 | limites de execução |
| `OBSMAP_SESSION_IDLE_MINUTES`, `OBSMAP_SESSION_ABSOLUTE_HOURS` | 30, 12 | sessões |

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
src/obsmap/
  config.py, db.py, audit.py            configuração, SQLite, auditoria encadeada
  inventory.py, actions.py, credentials.py
  datasources/  base (interface), prometheus, zabbix
  health.py                             cache e classificação de saúde
  telemetry.py                          OpenTelemetry (métricas, traces, logs JSON)
  security/     users (RBAC), sessions, totp, passwords, ratelimit
  executor/     ssh (TOFU), winrm (HTTPS), manager (limites, aprovação, cancelamento)
  web/          FastAPI, middlewares, rotas, frontend estático
  cli.py
deploy/demo/    docker compose: prometheus, nós Alpine (node_exporter + sshd), painel, caddy
tools/          fake_sources.py (Prometheus + Zabbix falsos) e fake_ctl.py (controle deles)
docs/           tutorial, segurança, observabilidade
```

Decisões de segurança: [docs/seguranca.md](docs/seguranca.md).
