# Observabilidade

O painel lê saúde da infraestrutura e também é **observado pela mesma stack**: expõe métricas
OpenTelemetry no formato Prometheus, gera traces e escreve logs JSON correlacionáveis.

## Como a saúde chega ao mapa

```
Prometheus  <── consulta a cada OBSMAP_HEALTH_INTERVAL (padrão 10 s) ──  HealthService (cache)
                                                                           │
navegadores ── GET /api/health a cada ~5 s (só lê o cache) ────────────────┘
```

- **Uma** consulta ao Prometheus por intervalo, não importa quantas abas estejam abertas.
- Consultas PromQL fixas no servidor ([prometheus.py](../src/obsmap/datasources/prometheus.py)),
  agregadas por `instance`. O casamento com o inventário é feito em Python, comparando com
  `labels.instance` do nó, sem interpolar nada em PromQL.
- Se o Prometheus cair, o painel mantém o último estado e mostra um aviso. Depois de 3 intervalos
  sem sucesso, todos os nós viram **sem dados** (cinza): nunca mostramos verde velho como atual.
- **Polling em vez de SSE**: o dado já muda em passos de 5 a 10 s, polling atravessa qualquer
  proxy sem configuração especial e não mantém uma conexão por aba. SSE fica como melhoria
  se a latência percebida virar problema.

### Status de cada nó

| Status | Cor | Regra |
|---|---|---|
| `down` | vermelho | `up == 0` |
| `critical` | vermelho | alerta **disparado** com `severity` `critical`/`page`/`high`/`disaster` |
| `warning` | amarelo | outro alerta disparado, ou CPU/memória/disco ≥ limite (`OBSMAP_WARN_*`, padrão 90%) |
| `ok` | verde | `up == 1` e nada acima |
| `unknown` | cinza | sem série `up`, sem label `instance`, sem fonte de dados ou dados velhos |

Alertas `pending` aparecem no detalhe do nó, mas não mudam a cor.

## Métricas do painel

Expostas em `http://OBSMAP_METRICS_ADDR:OBSMAP_METRICS_PORT/metrics`, numa **porta separada** da
aplicação. Assim o Prometheus coleta sem precisar de sessão, e essa porta pode ficar só na rede
interna.

| Métrica | Tipo | Rótulos |
|---|---|---|
| `http_server_request_duration_seconds` | histograma | `http_request_method`, `http_route` (template, ex.: `/api/runs/{run_id}`), `http_response_status_code` |
| `obsmap_datasource_query_duration_seconds` | histograma | `datasource`, `outcome` (`ok`/`partial`/`error`) |
| `obsmap_health_data_age_seconds` | gauge | idade do último dado de saúde obtido com sucesso |
| `obsmap_health_nodes` | gauge | `status`: quantos nós em cada estado |
| `obsmap_runs_total` | contador | `action`, `status` |
| `obsmap_run_duration_seconds` | histograma | `action`, `status` |
| `obsmap_run_verifications_total` | contador | `action`, `result` (`passed`, `failed`, `unavailable`, `cancelled`, `error`) |
| `obsmap_notifications_total` | contador | `channel` (`telegram`, `webhook`), `result` (`ok`, `failed`, `dropped`) |
| `obsmap_auth_logins_total` | contador | `result` (`success`/`bad_password`/`bad_totp`/`blocked`) |

O rótulo de rota é sempre o template. Caminhos desconhecidos viram `unmatched`, para que um
scanner não consiga explodir a cardinalidade.

## SLOs

Janela de 30 dias. As regras de gravação estão em
[deploy/demo/prometheus/slo.yml](../deploy/demo/prometheus/slo.yml).

| SLO | Objetivo | SLI (PromQL) |
|---|---|---|
| **Disponibilidade da API** | 99,5% das requisições sem 5xx | `1 - obsmap:http_error_ratio:rate5m` |
| **Latência da API** | 95% das requisições `/api/*` em menos de 250 ms | `obsmap:api_latency_good_ratio:rate5m` |
| **Frescor do mapa** | dado de saúde com menos de 30 s em 99% do tempo | `avg_over_time(obsmap:health_fresh:bool[30d])` |
| **Fonte de dados** | 99% das atualizações bem-sucedidas | `obsmap:datasource_success_ratio:rate5m` |

Alertas sobre o próprio painel (em [alerts.yml](../deploy/demo/prometheus/alerts.yml)):
`ObsmapPainelFora`, `ObsmapDadosDeSaudeAtrasados` e `ObsmapSLODisponibilidadeQueimandoRapido`. Este
último é o burn rate rápido: 14,4× o orçamento em 1h **e** em 5min, o padrão do SRE Workbook.

Por que esses SLOs: o operador confia no mapa para decidir onde agir. Por isso o **frescor** é
tão importante quanto a disponibilidade. Um mapa verde e velho é pior do que um mapa fora do ar.

## Traces

Spans criados:

- `GET /api/...`: um por requisição (kind SERVER), com rota, método e status;
- `health.refresh`: cada consulta à fonte de dados;
- `run.execute`: cada execução, com id, ação, nº de alvos e status final.

Para exportar, defina as variáveis padrão do OpenTelemetry. Exemplo com Jaeger ou Tempo:

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://jaeger:4318   # OTLP/HTTP
```

Sem essas variáveis, os spans existem só para a correlação nos logs (não são exportados).

## Logs

JSON em uma linha no stdout (`OBSMAP_LOG_JSON=false` para texto), com `trace_id`/`span_id` quando há
span ativo. Assim dá para ir de um log para o trace no Grafana (Loki → Tempo).

```json
{"ts": "2026-11-19T14:08:06.073+00:00", "level": "INFO", "logger": "obsmap.access",
 "msg": "request", "trace_id": "89fd...", "span_id": "64d5...", "method": "GET",
 "route": "/api/health", "status": 200, "duration_ms": 9.2, "client": "127.0.0.1"}
```

Loggers: `obsmap.access` (uma linha por requisição), `obsmap.health` (falhas da fonte de
dados, com o detalhe que **não** vai para o navegador) e `obsmap.runs` (execuções finalizadas).
Logs não substituem a auditoria: o registro oficial de quem fez o quê continua no `audit.log`
encadeado.
