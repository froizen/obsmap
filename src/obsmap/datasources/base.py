"""Interface comum das fontes de dados de saúde (Prometheus e Zabbix)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal, Protocol, runtime_checkable

from obsmap.inventory import Node

AlertState = Literal["firing", "pending"]


class DatasourceError(Exception):
    """Falha ao consultar a fonte de dados (rede, HTTP, resposta inválida)."""


@dataclass(frozen=True)
class Alert:
    name: str
    state: AlertState
    severity: str = "none"
    summary: str = ""
    description: str = ""
    active_at: str | None = None
    source: str = ""  # fonte que gerou o alerta (prometheus, zabbix)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class NodeMetrics:
    """Dados brutos de um nó. None = métrica sem dado (não é o mesmo que zero)."""

    up: bool | None = None
    cpu_pct: float | None = None
    memory_pct: float | None = None
    disk_pct: float | None = None
    alerts: list[Alert] = field(default_factory=list)


@dataclass(frozen=True)
class Snapshot:
    metrics: dict[str, NodeMetrics]  # chave: nome do nó no inventário
    partial_errors: list[str] = field(default_factory=list)


class Datasource(Protocol):
    name: str

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        """Busca a saúde dos nós. Levanta DatasourceError se não der para saber nem o `up`."""
        ...

    async def aclose(self) -> None: ...


# Série de CPU por nó, em pontos igualmente espaçados (None = sem dado naquele instante).
CpuHistory = dict[str, list[float | None]]


@runtime_checkable
class HistorySource(Protocol):
    """Opcional: fontes que sabem devolver o histórico recente de CPU (gráfico do cartão)."""

    async def cpu_history(self, nodes: list[Node], minutes: int, step_s: int) -> CpuHistory: ...
