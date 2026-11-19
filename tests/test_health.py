from __future__ import annotations

import time

import pytest

from mapainfra.config import Thresholds
from mapainfra.datasources.base import Alert, DatasourceError, NodeMetrics, Snapshot
from mapainfra.health import HealthService, classify
from mapainfra.inventory import Inventory, Node
from mapainfra.telemetry import Telemetry

T = Thresholds(cpu=90, memory=90, disk=90)

INV = Inventory.model_validate(
    {
        "groups": {"web": {}, "db": {}},
        "nodes": [
            {"name": "web-01", "group": "web", "os": "linux", "address": "a", "credential": "c"},
            {"name": "db-01", "group": "db", "os": "linux", "address": "b", "credential": "c"},
        ],
    }
)


def _alert(severity: str, state: str = "firing") -> Alert:
    return Alert(name=f"A-{severity}", state=state, severity=severity)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("metrics", "status"),
    [
        (NodeMetrics(), "unknown"),
        (NodeMetrics(up=False, alerts=[_alert("warning")]), "down"),
        (NodeMetrics(up=True, alerts=[_alert("critical")]), "critical"),
        (NodeMetrics(up=True, alerts=[_alert("warning")]), "warning"),
        (NodeMetrics(up=True, alerts=[_alert("critical", "pending")]), "ok"),  # pending não conta
        (NodeMetrics(up=True, cpu_pct=95.0), "warning"),
        (NodeMetrics(up=True, disk_pct=90.0), "warning"),
        (NodeMetrics(up=True, cpu_pct=10.0, memory_pct=20.0, disk_pct=30.0), "ok"),
    ],
)
def test_classificacao(metrics: NodeMetrics, status: str) -> None:
    assert classify(metrics, T)[0] == status


def test_motivos_legiveis() -> None:
    _, reasons = classify(NodeMetrics(up=True, memory_pct=97.4), T)
    assert reasons == ["memória em 97% (limite 90%)"]


class FakeDS:
    name = "fake"

    def __init__(self) -> None:
        self.metrics = {
            "web-01": NodeMetrics(up=True, cpu_pct=10.0),
            "db-01": NodeMetrics(up=False),
        }
        self.fail = False
        self.calls = 0

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        self.calls += 1
        if self.fail:
            raise DatasourceError("prometheus fora")
        return Snapshot(dict(self.metrics))

    async def aclose(self) -> None:
        pass


async def test_refresh_e_view_filtrada() -> None:
    ds = FakeDS()
    svc = HealthService(ds, INV, T, 10, Telemetry())
    await svc.refresh()
    view = svc.view({"web-01"})
    assert set(view["nodes"]) == {"web-01"}  # db-01 não é visível
    assert view["nodes"]["web-01"]["status"] == "ok"
    assert view["stale"] is False and view["error"] is None
    assert svc.counts() == {"ok": 1, "warning": 0, "critical": 0, "down": 1, "unknown": 0}


async def test_erro_mantem_dados_ate_envelhecer() -> None:
    ds = FakeDS()
    svc = HealthService(ds, INV, T, 10, Telemetry())
    await svc.refresh()
    ds.fail = True
    await svc.refresh()
    view = svc.view({"web-01", "db-01"})
    assert view["error"] == "fonte de dados indisponível"  # genérico para o navegador
    assert view["nodes"]["db-01"]["status"] == "down"  # ainda dentro da janela
    later = time.time() + 31
    assert svc.view({"web-01"}, now=later)["nodes"]["web-01"]["status"] == "unknown"
    assert svc.view({"web-01"}, now=later)["stale"] is True


async def test_sem_datasource_tudo_desconhecido() -> None:
    svc = HealthService(None, INV, T, 10, Telemetry())
    await svc.refresh()
    view = svc.view({"web-01", "db-01"})
    assert view["datasource"] is None
    assert {n["status"] for n in view["nodes"].values()} == {"unknown"}
    assert view["nodes"]["web-01"]["reasons"] == ["sem fonte de dados configurada"]


async def test_loop_atualiza_em_segundo_plano() -> None:
    import asyncio

    ds = FakeDS()
    svc = HealthService(ds, INV, T, 2, Telemetry())
    svc.start()
    for _ in range(50):
        if ds.calls:
            break
        await asyncio.sleep(0.01)
    await svc.stop()
    assert ds.calls >= 1
