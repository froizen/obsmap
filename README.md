# mapainfra (nome provisório)

Painel self-hosted que mostra a infraestrutura num mapa com saúde em tempo real e permite
executar ações aprovadas (runbooks) nos nós, com auditoria encadeada por hash e controle de acesso.

Status: **etapa 1 (base segura) em andamento**.

## Desenvolvimento

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt   # Linux/macOS: .venv/bin/pip
.venv/Scripts/pip install --no-deps -e .
pytest
ruff check . && ruff format --check . && mypy
```
