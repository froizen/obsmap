from __future__ import annotations

import asyncio

import pytest

from obsmap.datasources.base import Alert, DatasourceError, NodeMetrics, Snapshot
from obsmap.datasources.composite import CompositeDatasource, merge
from obsmap.inventory import Node

NODES = [
    Node(name=n, group="g", os="linux", address="x", credential="c")
    for n in ("web-01", "web-02", "db-01")
]


class DS:
    def __init__(self, name: str, metrics: dict[str, NodeMetrics] | BaseException) -> None:
        self.name = name
        self.metrics = metrics
        self.closed = False

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        if isinstance(self.metrics, BaseException):
            raise self.metrics
        return Snapshot(dict(self.metrics), ["parcial x"] if self.name == "zabbix" else [])

    async def aclose(self) -> None:
        self.closed = True


A_PROM = Alert(name="HighCPU", state="firing", severity="warning", source="prometheus")
A_ZBX = Alert(name="Agent down", state="firing", severity="high", source="zabbix")


@pytest.mark.parametrize(
    ("ups", "expected"),
    [
        ([True, None], True),
        ([True, False], False),  # o pior caso vence
        ([None, None], None),
        ([None, False], False),
    ],
)
def test_merge_up(ups: list[bool | None], expected: bool | None) -> None:
    assert merge([NodeMetrics(up=u) for u in ups]).up is expected


def test_merge_metricas_e_alertas() -> None:
    m = merge(
        [
            NodeMetrics(up=True, cpu_pct=None, memory_pct=40.0, alerts=[A_PROM]),
            NodeMetrics(up=True, cpu_pct=70.0, memory_pct=99.0, disk_pct=10.0, alerts=[A_ZBX]),
        ]
    )
    assert m.cpu_pct == 70.0  # Prometheus sem dado: vem do Zabbix
    assert m.memory_pct == 40.0  # os dois têm: vale a primeira fonte
    assert m.disk_pct == 10.0
    assert [a.source for a in m.alerts] == ["prometheus", "zabbix"]


async def test_composta_mescla_por_no() -> None:
    prom = DS("prometheus", {"web-01": NodeMetrics(up=True, alerts=[A_PROM])})
    zbx = DS("zabbix", {"web-01": NodeMetrics(up=True), "web-02": NodeMetrics(up=False)})
    ds = CompositeDatasource([prom, zbx])
    snap = await ds.fetch(NODES)
    assert ds.name == "prometheus+zabbix"
    assert snap.metrics["web-01"].up is True and snap.metrics["web-01"].alerts == [A_PROM]
    assert snap.metrics["web-02"].up is False  # só o Zabbix conhece
    assert snap.metrics["db-01"].up is None  # ninguém conhece
    assert snap.partial_errors == ["zabbix: parcial x"]
    await ds.aclose()
    assert prom.closed and zbx.closed


async def test_uma_fonte_fora_vira_parcial() -> None:
    prom = DS("prometheus", DatasourceError("conexão recusada"))
    zbx = DS("zabbix", {"web-01": NodeMetrics(up=True)})
    snap = await CompositeDatasource([prom, zbx]).fetch(NODES)
    assert snap.metrics["web-01"].up is True
    assert "prometheus: conexão recusada" in snap.partial_errors


async def test_todas_fora_e_erro_total() -> None:
    ds = CompositeDatasource(
        [DS("prometheus", DatasourceError("a")), DS("zabbix", DatasourceError("b"))]
    )
    with pytest.raises(DatasourceError, match="prometheus: a; zabbix: b"):
        await ds.fetch(NODES)


async def test_cancelamento_nao_e_engolido() -> None:
    ds = CompositeDatasource([DS("prometheus", asyncio.CancelledError()), DS("zabbix", {})])
    with pytest.raises(asyncio.CancelledError):
        await ds.fetch(NODES)
