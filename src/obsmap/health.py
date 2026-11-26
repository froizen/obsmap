"""Saúde dos nós: consulta periódica à fonte de dados, com cache em memória.

O navegador consulta só o cache (`/api/health`), nunca dispara consulta direta ao
Prometheus: N abas abertas = 1 consulta a cada `health_interval_s`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from obsmap.config import Thresholds
from obsmap.datasources.base import Datasource, DatasourceError, NodeMetrics
from obsmap.inventory import Inventory
from obsmap.telemetry import Telemetry

log = logging.getLogger("obsmap.health")

Status = Literal["ok", "warning", "critical", "down", "unknown"]
STALE_FACTOR = 3  # sem sucesso há mais de 3 intervalos: dados viram "desconhecido"


def classify(m: NodeMetrics, t: Thresholds) -> tuple[Status, list[str]]:
    """Status do nó e motivos legíveis. Ordem: sem dado < fora < crítico < atenção < ok."""
    if m.up is None:
        return "unknown", ["sem dados de up para este nó"]
    if not m.up:
        return "down", ["alvo fora do ar (up == 0)"]
    firing = [a for a in m.alerts if a.state == "firing"]
    critical = [a for a in firing if a.severity.lower() in {"critical", "page", "disaster", "high"}]
    if critical:
        return "critical", [f"alerta {a.name}" for a in critical]
    reasons = [f"alerta {a.name}" for a in firing]
    for label, value, limit in (
        ("CPU", m.cpu_pct, t.cpu),
        ("memória", m.memory_pct, t.memory),
        ("disco", m.disk_pct, t.disk),
    ):
        if value is not None and value >= limit:
            reasons.append(f"{label} em {value:.0f}% (limite {limit:.0f}%)")
    if reasons:
        return "warning", reasons
    return "ok", []


@dataclass
class NodeHealth:
    status: Status
    reasons: list[str]
    metrics: NodeMetrics

    def to_dict(self) -> dict[str, Any]:
        m = self.metrics
        return {
            "status": self.status,
            "reasons": self.reasons,
            "up": m.up,
            "cpu_pct": m.cpu_pct,
            "memory_pct": m.memory_pct,
            "disk_pct": m.disk_pct,
            "alerts": [a.to_dict() for a in m.alerts],
        }


@dataclass
class _State:
    nodes: dict[str, NodeHealth] = field(default_factory=dict)
    last_success: float | None = None
    last_attempt: float | None = None
    error: str | None = None
    partial_errors: list[str] = field(default_factory=list)


class HealthService:
    def __init__(
        self,
        datasource: Datasource | None,
        inventory: Inventory,
        thresholds: Thresholds,
        interval_s: int,
        telemetry: Telemetry,
    ) -> None:
        self.datasource = datasource
        self.inventory = inventory
        self.thresholds = thresholds
        self.interval_s = interval_s
        self.telemetry = telemetry
        self._state = _State()
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        # chamados depois de cada consulta (com sucesso ou não): alimentam o stream ao vivo
        self.listeners: list[Callable[[], None]] = []

    # --- ciclo ------------------------------------------------------------------------

    async def refresh(self) -> None:
        """Uma consulta à fonte de dados. Em erro, mantém os últimos dados (que envelhecem)."""
        if self.datasource is None:
            return
        async with self._lock:
            ds = self.datasource
            started = time.perf_counter()
            outcome = "ok"
            self._state.last_attempt = time.time()
            with self.telemetry.span("health.refresh", datasource=ds.name) as span:
                try:
                    async with asyncio.timeout(max(5, self.interval_s * 2)):
                        snap = await ds.fetch(self.inventory.nodes)
                except (DatasourceError, TimeoutError) as exc:
                    outcome = "error"
                    msg = "tempo esgotado" if isinstance(exc, TimeoutError) else str(exc)
                    self._state.error = msg
                    span.set_attribute("error.message", msg)
                    log.warning("falha ao consultar fonte de dados", extra={"error": msg})
                else:
                    if snap.partial_errors:
                        outcome = "partial"
                        log.warning("consulta parcial", extra={"errors": snap.partial_errors})
                    self._state.nodes = {
                        name: NodeHealth(*classify(m, self.thresholds), m)
                        for name, m in snap.metrics.items()
                    }
                    self._state.last_success = time.time()
                    self._state.error = None
                    self._state.partial_errors = snap.partial_errors
                finally:
                    self.telemetry.datasource_duration.record(
                        time.perf_counter() - started,
                        {"datasource": ds.name, "outcome": outcome},
                    )
            self.telemetry.set_health(self._state.last_success, self.counts())
        for listener in self.listeners:
            try:
                listener()
            except Exception:  # um ouvinte com defeito não para a consulta de saúde
                log.exception("erro em ouvinte da saúde")

    async def _loop(self) -> None:
        while True:
            try:
                await self.refresh()
            except Exception:  # nunca deixar o loop morrer
                log.exception("erro inesperado no loop de saúde")
            await asyncio.sleep(self.interval_s)

    def start(self) -> None:
        if self.datasource is not None and self._task is None:
            self._task = asyncio.get_running_loop().create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
        if self.datasource is not None:
            await self.datasource.aclose()

    async def wait_for(
        self, names: list[str], accept: frozenset[str], timeout_s: float
    ) -> tuple[bool, dict[str, str]] | None:
        """Verificação pós-runbook: reconsulta a fonte até todos os nós estarem em `accept`.

        Devolve (passou, status por nó) ou None se não há fonte de dados. Cada tentativa é
        uma consulta nova (não o cache), e o intervalo entre elas respeita o da saúde.
        """
        if self.datasource is None:
            return None
        poll = max(1.0, min(float(self.interval_s), 5.0))
        deadline = time.monotonic() + timeout_s
        while True:
            await self.refresh()
            statuses: dict[str, str] = {n: self.node(n).status for n in names}
            if all(s in accept for s in statuses.values()):
                return True, statuses
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, statuses
            await asyncio.sleep(min(poll, remaining))

    # --- leitura -----------------------------------------------------------------------

    def is_stale(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        last = self._state.last_success
        return last is None or now - last > self.interval_s * STALE_FACTOR

    def node(self, name: str, now: float | None = None) -> NodeHealth:
        h = self._state.nodes.get(name)
        if h is None or self.is_stale(now):
            reason = (
                "sem fonte de dados configurada"
                if self.datasource is None
                else "dados de saúde desatualizados ou indisponíveis"
            )
            return NodeHealth("unknown", [reason], h.metrics if h else NodeMetrics())
        return h

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(("ok", "warning", "critical", "down", "unknown"), 0)
        for n in self.inventory.nodes:
            out[self.node(n.name).status] += 1
        return out

    def view(self, visible: set[str], now: float | None = None) -> dict[str, Any]:
        now = time.time() if now is None else now
        st = self._state
        return {
            "datasource": self.datasource.name if self.datasource else None,
            "interval_s": self.interval_s,
            "updated_at": st.last_success,
            "age_s": None if st.last_success is None else round(now - st.last_success, 1),
            "stale": self.is_stale(now),
            # mensagem genérica para o navegador; o detalhe vai para o log do servidor
            "error": "fonte de dados indisponível" if st.error else None,
            "partial": bool(st.partial_errors),
            "nodes": {
                n.name: self.node(n.name, now).to_dict()
                for n in self.inventory.nodes
                if n.name in visible
            },
        }
