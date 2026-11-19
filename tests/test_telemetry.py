from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from prometheus_client import generate_latest

from mapainfra.config import Settings
from mapainfra.datasources.base import NodeMetrics, Snapshot
from mapainfra.inventory import Node
from mapainfra.security.users import Role
from mapainfra.telemetry import JsonFormatter, Telemetry
from mapainfra.web.app import build_state, create_app
from mapainfra.web.state import AppState

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"


class DS:
    name = "fake"

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        return Snapshot(
            {
                n.name: NodeMetrics(
                    up=n.name != "web-02", cpu_pct=12.0 if n.os == "linux" else None
                )
                for n in nodes
            }
        )

    async def aclose(self) -> None:
        pass


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    settings = Settings(
        data_dir=tmp_path,
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
    )
    st = build_state(settings, datasource=DS(), telemetry=Telemetry())
    yield st
    st.db.close()


def _metrics(state: AppState) -> str:
    return generate_latest(state.telemetry.registry).decode()


def test_metricas_http_usam_template_da_rota(state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["*"])
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        c.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
        c.get("/api/runs/abc123")
        c.get("/api/runs/def456")
        c.get("/nao/existe/123")
        text = _metrics(state)  # antes do shutdown do MeterProvider no fim do lifespan
    assert 'http_route="/api/runs/{run_id}"' in text
    assert "abc123" not in text and "def456" not in text  # sem cardinalidade por id
    assert 'http_route="unmatched"' in text
    assert "http_server_request_duration_seconds_bucket" in text
    assert "mapa_auth_logins_total{" in text and 'result="success"' in text


async def test_metricas_de_saude(state: AppState) -> None:
    await state.health.refresh()
    text = _metrics(state)
    assert "mapa_health_data_age_seconds" in text
    assert "mapa_health_nodes{" in text and 'status="down"' in text
    assert "mapa_datasource_query_duration_seconds_count{" in text


def test_api_health(state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["web"])
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        assert c.get("/api/health").status_code == 401
        c.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
        h = c.get("/api/health")
        for _ in range(100):  # o loop de saúde roda em segundo plano
            if h.json()["updated_at"]:
                break
            h = c.get("/api/health")
    body = h.json()
    assert set(body["nodes"]) == {"web-01", "web-02"}  # só o grupo web
    assert body["nodes"]["web-01"]["status"] == "ok"
    assert body["nodes"]["web-02"]["status"] == "down"
    assert body["datasource"] == "fake"


def test_log_json_com_trace_id() -> None:
    tel = Telemetry()
    record = logging.LogRecord("mapainfra.x", logging.INFO, "f", 1, "olá", None, None)
    record.route = "/api/x"
    with tel.span("teste"):
        out = json.loads(JsonFormatter().format(record))
    assert out["msg"] == "olá" and out["route"] == "/api/x"
    assert len(out["trace_id"]) == 32 and len(out["span_id"]) == 16
