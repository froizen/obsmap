# Contribuindo

Obrigado pelo interesse. O obsmap ainda é um projeto pequeno: antes de uma mudança grande,
abra uma issue para conversar sobre a ideia.

## Ambiente

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv/Scripts/activate
pip install -r requirements-dev.txt && pip install --no-deps -e .
pre-commit install
```

O [tutorial, parte A](docs/tutorial.md#a-local-sem-docker) sobe o painel com Prometheus e
Zabbix falsos, sem Docker.

## Antes de abrir o PR

```bash
ruff check . && ruff format --check . && mypy
pytest
```

- Commits pequenos, com o teste junto da mudança.
- Dependência nova: versão fixada em `requirements*.txt` (o CI roda `pip-audit`).
- Mudança no que aparece na tela: confira no navegador, com tema claro e escuro.
- Mudança de comportamento: uma linha no `CHANGELOG.md`, em `[Unreleased]`.

## Regras que não mudam

O obsmap executa comandos em servidores, então algumas decisões não são negociáveis. Elas
estão em [docs/seguranca.md](docs/seguranca.md), entre elas:

- o navegador manda só o **nome** do nó e o id do runbook; nunca IP, host, comando ou PromQL;
- toda checagem de permissão e de risco acontece **no servidor**, não só na interface;
- nada de `unsafe-inline`, CDN ou asset externo no frontend;
- nenhum segredo em log, auditoria ou resposta da API.

Um PR que afrouxe uma dessas regras precisa explicar por quê, e provavelmente vai ser
recusado. Encontrou uma vulnerabilidade? Siga o [SECURITY.md](SECURITY.md), não abra issue.

## Licença

Ao contribuir, você concorda que sua contribuição seja licenciada sob a
[Apache-2.0](LICENSE), a mesma do projeto.
