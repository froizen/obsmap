"""Histórico de CPU do cartão: query_range no Prometheus, mescla de fontes e cache."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from obsmap.config import PrometheusSettings, Thresholds
from obsmap.datasources.base import CpuHistory, DatasourceError, Snapshot
from obsmap.datasources.composite import CompositeDatasource
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.health import HISTORY_MINUTES, HISTORY_STEP_S, HealthService
from obsmap.inventory import Inventory, Node, load_inventory
from obsmap.telemetry import Telemetry

ROOT = Path(__file__).parent.parent
NOW = 1_699_999_980.0  # múltiplo de 30 (o fim da janela é alinhado ao passo)
START = NOW - 15 * 60
T = Thresholds(cpu=90, memory=90, disk=90)


def _node(name: str, instance: str | None) -> Node:
    labels = {"instance": instance} if instance else {}
    return Node(name=name, group="g", os="linux", address="x", credential="c", labels=labels)


NODES = [_node("web-01", "web-01:9100"), _node("web-02", "web-02:9100"), _node("x", None)]


def _ds(handler: Any) -> PrometheusDatasource:
    return PrometheusDatasource(
        PrometheusSettings(url="http://prom:9090"), transport=httpx.MockTransport(handler)
    )


def _matrix(series: dict[str, list[list[Any]]]) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {
            "resultType": "matrix",
            "result": [{"metric": {"instance": i}, "values": v} for i, v in series.items()],
        },
    }


def test_prometheus_cpu_history_alinha_pontos_e_marca_buracos() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        body = _matrix(
            {
                "web-01:9100": [
                    [START, "10"],
                    [START + 30, "20"],
                    [START + 60, "NaN"],
                    [NOW, "55.56"],
                ],
                "fora-do-inventario:9100": [[START, "99"]],
            }
        )
        # segunda série da mesma instance (ex.: dois jobs): vale o pior caso
        body["data"]["result"].append(
            {"metric": {"instance": "web-01:9100"}, "values": [[START, "15"]]}
        )
        return httpx.Response(200, json=body)

    hist = asyncio.run(_ds(handler).cpu_history(NODES, 15, 30, now=NOW + 7))
    assert set(hist) == {"web-01"}  # sem série (web-02) ou sem label (x): sem gráfico
    row = hist["web-01"]
    assert len(row) == 31
    assert row[0] == 15.0 and row[1] == 20.0 and row[2] is None and row[-1] == 55.6
    q = seen[0].url.params
    assert seen[0].url.path == "/api/v1/query_range"
    assert q["step"] == "30" and float(q["end"]) == NOW and float(q["start"]) == START
    assert "node_cpu_seconds_total" in q["query"]  # consulta fixa do servidor


def test_prometheus_history_resposta_errada() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"status": "success", "data": {"resultType": "vector"}})

    with pytest.raises(DatasourceError):
        asyncio.run(_ds(handler).cpu_history(NODES, 15, 30, now=NOW))


class FakeDS:
    def __init__(self, name: str, history: CpuHistory | None = None, fail: bool = False) -> None:
        self.name = name
        self.history = history or {}
        self.fail = fail
        self.calls = 0

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        return Snapshot({})

    async def aclose(self) -> None:
        pass

    async def cpu_history(self, nodes: list[Node], minutes: int, step_s: int) -> CpuHistory:
        self.calls += 1
        if self.fail:
            raise DatasourceError("fora")
        return dict(self.history)


class NoHistoryDS:
    name = "zabbix"

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        return Snapshot({})

    async def aclose(self) -> None:
        pass


def test_composite_primeira_fonte_vence_e_erro_parcial_nao_derruba() -> None:
    a = FakeDS("a", {"web-01": [1.0]})
    b = FakeDS("b", {"web-01": [9.0], "web-02": [2.0]})
    comp = CompositeDatasource([a, b, NoHistoryDS()])  # type: ignore[list-item]
    assert asyncio.run(comp.cpu_history(NODES, 15, 30)) == {"web-01": [1.0], "web-02": [2.0]}
    comp = CompositeDatasource([FakeDS("a", fail=True), b])  # type: ignore[list-item]
    assert asyncio.run(comp.cpu_history(NODES, 15, 30))["web-01"] == [9.0]
    comp = CompositeDatasource([FakeDS("a", fail=True), FakeDS("b", fail=True)])  # type: ignore[list-item]
    with pytest.raises(DatasourceError):
        asyncio.run(comp.cpu_history(NODES, 15, 30))


INV = Inventory.model_validate(
    {
        "groups": {"web": {}, "db": {}},
        "nodes": [
            {"name": "web-01", "group": "web", "os": "linux", "address": "a", "credential": "c"},
            {"name": "db-01", "group": "db", "os": "linux", "address": "b", "credential": "c"},
        ],
    }
)


def test_health_history_cache_visibilidade_e_erro() -> None:
    ds = FakeDS("fake", {"web-01": [1.0, 2.0], "db-01": [3.0]})
    svc = HealthService(ds, INV, T, 10, Telemetry())  # type: ignore[arg-type]

    async def main() -> None:
        h = await svc.history({"web-01"}, now=1000)
        assert h["supported"] and not h["error"]
        assert h["nodes"] == {"web-01": [1.0, 2.0]}  # db-01 não é visível
        assert (h["minutes"], h["step_s"]) == (HISTORY_MINUTES, HISTORY_STEP_S)
        await svc.history({"web-01", "db-01"}, now=1030)  # dentro do cache: não consulta
        assert ds.calls == 1
        ds.fail = True
        h = await svc.history({"web-01"}, now=1061)
        assert h["error"] and h["nodes"] == {"web-01": [1.0, 2.0]}  # último conhecido
        await svc.history({"web-01"}, now=1070)  # erro também respeita o cache
        assert ds.calls == 2

    asyncio.run(main())


def test_health_history_sem_suporte_ou_sem_fonte() -> None:
    for ds in (NoHistoryDS(), None):
        svc = HealthService(ds, INV, T, 10, Telemetry())  # type: ignore[arg-type]
        h = asyncio.run(svc.history({"web-01"}))
        assert h["supported"] is False and h["nodes"] == {}


@pytest.fixture
def fake_prometheus() -> Iterator[str]:
    spec = importlib.util.spec_from_file_location(
        "fake_prometheus", ROOT / "tools/fake_prometheus.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.reset()
    server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()


def test_prometheus_falso_responde_query_range(fake_prometheus: str) -> None:
    inv = load_inventory(ROOT / "examples/inventory.yaml")
    ds = PrometheusDatasource(PrometheusSettings(url=fake_prometheus))

    async def main() -> CpuHistory:
        try:
            return await ds.cpu_history(inv.nodes, 15, 30)
        finally:
            await ds.aclose()

    hist = asyncio.run(main())
    assert "web-01" in hist and len(hist["web-01"]) == 31
    assert all(v is not None and 0 <= v <= 100 for v in hist["web-01"])
    json.dumps(hist)  # vai para o navegador como JSON


def test_rota_history_so_grupos_visiveis(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from obsmap.config import Settings
    from obsmap.security.users import Role
    from obsmap.web.app import build_state, create_app

    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=ROOT / "examples/inventory.yaml",
        actions_path=ROOT / "examples/actions.yaml",
        credentials_path=tmp_path / "nada.yaml",
    )
    inv = load_inventory(settings.inventory_path)
    ds = FakeDS("fake", {n.name: [1.0] for n in inv.nodes})
    state = build_state(settings, runners={}, datasource=ds)  # type: ignore[arg-type]
    state.users.create("leitor", "senha-bem-comprida-1", Role.READER, groups=["web"])
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        assert c.get("/api/history").status_code == 401
        r = c.post(
            "/api/auth/login", json={"username": "leitor", "password": "senha-bem-comprida-1"}
        )
        assert r.status_code == 200
        nodes = c.get("/api/history").json()["nodes"]
    web = {n.name for n in inv.nodes if n.group == "web"}
    assert set(nodes) == web and web
    state.db.close()
