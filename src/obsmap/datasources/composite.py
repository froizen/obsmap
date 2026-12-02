"""Várias fontes de dados ao mesmo tempo (ex.: Prometheus + Zabbix), mescladas por nó.

Regras de mesclagem, nesta ordem de confiança:

- `up`: se alguma fonte diz que o nó está fora, ele está fora (o pior caso vence); se alguma
  diz que está no ar e nenhuma diz que está fora, está no ar; senão, sem dado.
- CPU, memória e disco: o maior valor entre as fontes (o pior caso vence, como no `up`). Assim
  a barra nunca contradiz o alerta: se o Zabbix diz disco em 95%, o mapa não mostra 29%.
- alertas: a união, cada um marcado com a fonte de origem.

Uma fonte com erro não derruba as outras: vira erro parcial. Só quando todas falham a
atualização inteira falha (e o mapa mantém o último estado, que envelhece até ficar cinza).
"""

from __future__ import annotations

import asyncio

from obsmap.datasources.base import (
    CpuHistory,
    Datasource,
    DatasourceError,
    HistorySource,
    NodeMetrics,
    Snapshot,
)
from obsmap.inventory import Node


class CompositeDatasource:
    def __init__(self, sources: list[Datasource]) -> None:
        if len(sources) < 2:
            raise ValueError("CompositeDatasource precisa de ao menos duas fontes")
        self.sources = sources
        self.name = "+".join(s.name for s in sources)

    async def aclose(self) -> None:
        await asyncio.gather(*(s.aclose() for s in self.sources), return_exceptions=True)

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        results = await asyncio.gather(
            *(s.fetch(nodes) for s in self.sources), return_exceptions=True
        )
        snaps: list[Snapshot] = []
        errors: list[str] = []
        for source, result in zip(self.sources, results, strict=True):
            if isinstance(result, BaseException):
                if not isinstance(result, Exception):
                    raise result  # CancelledError etc.: não engolir
                errors.append(f"{source.name}: {result}")
            else:
                snaps.append(result)
                errors.extend(f"{source.name}: {e}" for e in result.partial_errors)
        if not snaps:
            raise DatasourceError("; ".join(errors) or "nenhuma fonte respondeu")
        metrics = {
            node.name: merge([s.metrics.get(node.name, NodeMetrics()) for s in snaps])
            for node in nodes
        }
        return Snapshot(metrics, errors)

    async def cpu_history(self, nodes: list[Node], minutes: int, step_s: int) -> CpuHistory:
        """Histórico da primeira fonte que tiver o nó (mesma ordem de confiança da CPU)."""
        capable = [s for s in self.sources if isinstance(s, HistorySource)]
        results = await asyncio.gather(
            *(s.cpu_history(nodes, minutes, step_s) for s in capable), return_exceptions=True
        )
        out: CpuHistory = {}
        failed = 0
        for result in results:
            if isinstance(result, BaseException):
                if not isinstance(result, Exception):
                    raise result
                failed += 1
                continue
            for name, row in result.items():
                out.setdefault(name, row)
        if capable and failed == len(capable):
            raise DatasourceError("nenhuma fonte devolveu histórico")
        return out


def merge(parts: list[NodeMetrics]) -> NodeMetrics:
    ups = [p.up for p in parts if p.up is not None]
    up = None if not ups else all(ups)

    def worst(attr: str) -> float | None:
        values = [v for p in parts if (v := getattr(p, attr)) is not None]
        return max(values) if values else None

    return NodeMetrics(
        up=up,
        cpu_pct=worst("cpu_pct"),
        memory_pct=worst("memory_pct"),
        disk_pct=worst("disk_pct"),
        alerts=[a for p in parts for a in p.alerts],
    )
