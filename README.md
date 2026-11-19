# mapainfra (nome provisório)

Painel **self-hosted** que mostra a infraestrutura num mapa e permite executar ações
pré-aprovadas (semente dos runbooks) nos nós, com auditoria encadeada por hash, RBAC e MFA.

Status: **etapa 1 (base segura) implementada**. Saúde em tempo real (Prometheus) vem na etapa 2;
runbooks completos e verificação pós-execução na etapa 3.

## Como funciona

- O **inventário** (`examples/inventory.yaml`) é a allowlist: o navegador só envia o *nome* do nó.
  Endereço e credencial nunca saem do servidor.
- O **catálogo de ações** (`examples/actions.yaml`) define comandos com parâmetros tipados
  (enum, int com faixa, string com regex de allowlist). Não existe "comando livre".
- Ações de risco `high` ficam em `pending_approval` até **outra pessoa** com permissão aprovar.
- Toda ação relevante vai para `data/audit.log` (hash encadeado, 0600, segredos mascarados).

## Rodando localmente

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt     # Linux/macOS: .venv/bin/...
.venv/Scripts/pip install --no-deps -e .

mapainfra check-config
mapainfra create-user admin --role admin --groups '*' --actions '*'
mapainfra create-user ana --role operator --groups web --actions uptime,disk-usage,service-restart
mapainfra serve            # http://localhost:8000 (HTTP só é aceito em loopback)
```

Operadores e admins cadastram o TOTP no primeiro login. Para executar de verdade, copie
`examples/credentials.example.yaml` para `data/credentials.yaml` e aponte para a chave SSH.

### Comandos

| Comando | O que faz |
|---|---|
| `mapainfra create-user NOME --role reader\|operator\|admin --groups a,b --actions x,y` | cria usuário (senha no terminal) |
| `mapainfra list-users` | lista usuários, papéis e permissões |
| `mapainfra reset-totp NOME` | remove o TOTP e derruba as sessões do usuário |
| `mapainfra verify-audit` | confere a cadeia de hash (sai com código 2 se adulterada) |
| `mapainfra check-config` | valida inventário, ações e credenciais |
| `mapainfra serve [--ssl-certfile/--ssl-keyfile \| --behind-proxy]` | sobe o painel |

### Configuração (variáveis de ambiente)

| Variável | Padrão |
|---|---|
| `MAPA_DATA_DIR` | `data` (banco, auditoria, credenciais) |
| `MAPA_INVENTORY` / `MAPA_ACTIONS` | `examples/*.yaml` |
| `MAPA_CREDENTIALS` | `$MAPA_DATA_DIR/credentials.yaml` |
| `MAPA_PUBLIC_URL` | `http://localhost:8000` (fora de localhost precisa ser `https://`) |
| `MAPA_MAX_TARGETS`, `MAPA_GLOBAL_CONCURRENCY`, `MAPA_USER_CONCURRENCY` | 10, 8, 2 |
| `MAPA_MAX_OUTPUT_BYTES`, `MAPA_DEFAULT_TIMEOUT`, `MAPA_MAX_TIMEOUT` | 65536, 60, 600 |
| `MAPA_SESSION_IDLE_MINUTES`, `MAPA_SESSION_ABSOLUTE_HOURS` | 30, 12 |

## Desenvolvimento

```bash
pytest
ruff check . && ruff format --check . && mypy
pre-commit install
```

O CI roda lint, mypy, testes, `pip-audit` e confere que a imagem Docker roda como não-root.

## Estrutura

```
src/mapainfra/
  config.py, db.py, audit.py          configuração, SQLite, auditoria encadeada
  inventory.py, actions.py, credentials.py
  security/  users (RBAC), sessions, totp, passwords, ratelimit
  executor/  ssh (TOFU), winrm (HTTPS), manager (limites, aprovação, cancelamento)
  web/       FastAPI, middlewares, rotas, frontend estático
  cli.py
```

Decisões de segurança: [docs/seguranca.md](docs/seguranca.md).
