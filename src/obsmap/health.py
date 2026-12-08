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
from obsmap.datasources.base import (
    CpuHistory,
    Datasource,
    DatasourceError,
    HistorySource,
    NodeMetrics,
)
from obsmap.inventory import Inventory
from obsmap.kubernetes import ClusterSnapshot, KubeSource, Workload
from obsmap.kubernetes import classify as classify_workload
from obsmap.telemetry import Telemetry

log = logging.getLogger("obsmap.health")

Status = Literal["ok", "warning", "critical", "down", "unknown"]
STALE_FACTOR = 3  # sem sucesso há mais de 3 intervalos: dados viram "desconhecido"
HISTORY_MINUTES = 15
HISTORY_STEP_S = 30
HISTORY_TTL_S = 60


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
    clusters: dict[str, ClusterSnapshot] = field(default_factory=dict)
    clusters_at: float | None = None  # último retrato dos clusters (kube-state-metrics)


def workload_summary(w: Workload, status: Status, reasons: list[str]) -> dict[str, Any]:
    return {
        "id": w.id,
        "namespace": w.namespace,
        "kind": w.kind,
        "name": w.name,
        "group": w.group,
        "status": status,
        "reasons": reasons,
        "desired": w.desired,
        "available": w.available,
        "pod_count": w.pod_count,
        "alerts": [a.to_dict() for a in w.alerts],
    }


class HealthService:
    def __init__(
        self,
        datasource: Datasource | None,
        inventory: Inventory,
        thresholds: Thresholds,
        interval_s: int,
        telemetry: Telemetry,
        kube: KubeSource | None = None,
    ) -> None:
        self.datasource = datasource
        self.kube = kube
        self.inventory = inventory
        self.thresholds = thresholds
        self.interval_s = interval_s
        self.telemetry = telemetry
        self._state = _State()
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        # chamados depois de cada consulta (com sucesso ou não): alimentam o stream ao vivo
        self.listeners: list[Callable[[], None]] = []
        self._history: CpuHistory = {}
        self._history_at: float | None = None
        self._history_error = False
        self._history_lock = asyncio.Lock()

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
            kube_task = asyncio.create_task(self._refresh_kube()) if self.kube is not None else None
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
            if kube_task is not None:
                await kube_task
            self.telemetry.set_health(self._state.last_success, self.counts())
        for listener in self.listeners:
            try:
                listener()
            except Exception:  # um ouvinte com defeito não para a consulta de saúde
                log.exception("erro em ouvinte da saúde")

    async def _refresh_kube(self) -> None:
        """Clusters Kubernetes, em paralelo com os nós. Erro aqui não derruba o mapa dos nós."""
        assert self.kube is not None
        try:
            async with asyncio.timeout(max(5, self.interval_s * 2)):
                clusters, _ = await self.kube.fetch()
        except (DatasourceError, TimeoutError) as exc:
            msg = "tempo esgotado" if isinstance(exc, TimeoutError) else str(exc)
            log.warning("falha ao consultar clusters", extra={"error": msg})
            return
        for name, snap in clusters.items():
            if snap.error or snap.partial_errors:
                log.warning(
                    "consulta de cluster com erro",
                    extra={"cluster": name, "error": snap.error, "errors": snap.partial_errors},
                )
        self._state.clusters = clusters
        self._state.clusters_at = time.time()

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
        if self.kube is not None:
            await self.kube.aclose()

    async def wait_for(
        self, names: list[str], accept: frozenset[str], timeout_s: float
    ) -> tuple[bool, dict[str, str]] | None:
        """Verificação pós-runbook: reconsulta a fonte até todos os alvos (nós ou workloads)
        estarem em `accept`.

        Devolve (passou, status por nó) ou None se não há fonte de dados. Cada tentativa é
        uma consulta nova (não o cache), e o intervalo entre elas respeita o da saúde.
        """
        if self.datasource is None:
            return None
        poll = max(1.0, min(float(self.interval_s), 5.0))
        deadline = time.monotonic() + timeout_s
        while True:
            await self.refresh()
            statuses: dict[str, str] = {n: self.status_of(n) for n in names}
            if all(s in accept for s in statuses.values()):
                return True, statuses
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False, statuses
            await asyncio.sleep(min(poll, remaining))

    # --- histórico de CPU (gráfico do cartão) ---------------------------------------------

    async def history(self, visible: set[str], now: float | None = None) -> dict[str, Any]:
        """CPU dos últimos minutos, do cache. No máximo uma consulta por `HISTORY_TTL_S`,
        quantas abas estiverem abertas. Em erro, devolve o último histórico conhecido."""
        ds = self.datasource
        supported = isinstance(ds, HistorySource)
        if isinstance(ds, HistorySource):
            async with self._history_lock:
                now_ = time.time() if now is None else now
                if self._history_at is None or now_ - self._history_at >= HISTORY_TTL_S:
                    self._history_at = now_  # também em erro: não martela a fonte fora do ar
                    try:
                        async with asyncio.timeout(max(5, self.interval_s * 2)):
                            self._history = await ds.cpu_history(
                                self.inventory.nodes, HISTORY_MINUTES, HISTORY_STEP_S
                            )
                        self._history_error = False
                    except (DatasourceError, TimeoutError) as exc:
                        self._history_error = True
                        log.warning("falha ao consultar histórico", extra={"error": str(exc)})
        return {
            "supported": supported,
            "minutes": HISTORY_MINUTES,
            "step_s": HISTORY_STEP_S,
            "error": self._history_error,
            "nodes": {k: v for k, v in self._history.items() if k in visible},
        }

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

    def clusters_stale(self, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        last = self._state.clusters_at
        return last is None or now - last > self.interval_s * STALE_FACTOR

    def workload(self, wid: str, now: float | None = None) -> tuple[Workload, Status, list[str]]:
        """Workload pelo id (cluster/namespace/tipo/nome), com status. KeyError se não existe."""
        cluster = wid.split("/", 1)[0]
        snap = self._state.clusters.get(cluster)
        w = next((w for w in (snap.workloads if snap else []) if w.id == wid), None)
        if w is None:
            raise KeyError(wid)
        if self.clusters_stale(now):
            return w, "unknown", ["dados do cluster desatualizados ou indisponíveis"]
        status, reasons = classify_workload(w)
        return w, status, reasons

    def find_workload(self, wid: str) -> Workload | None:
        """Workload do último retrato, sem status (para o executor conferir o alvo)."""
        try:
            return self.workload(wid)[0]
        except KeyError:
            return None

    def status_of(self, target: str) -> Status:
        """Status de um nó ou de um workload (id com "/")."""
        if "/" not in target:
            return self.node(target).status
        try:
            return self.workload(target)[1]
        except KeyError:
            return "unknown"

    def clusters_view(
        self, can_view_group: Callable[[str], bool], now: float | None = None
    ) -> list[dict[str, Any]]:
        """Clusters do inventário com os workloads que o usuário pode ver (pelo grupo)."""
        stale = self.clusters_stale(now)
        out = []
        for cluster in self.inventory.clusters:
            if not any(can_view_group(g) for g in cluster.namespaces.values()):
                continue
            snap = self._state.clusters.get(cluster.name)
            workloads = []
            for w in snap.workloads if snap else []:
                if not can_view_group(w.group):
                    continue
                status: Status = "unknown"
                reasons = ["dados do cluster desatualizados"]
                if not stale:
                    status, reasons = classify_workload(w)
                workloads.append(workload_summary(w, status, reasons))
            out.append(
                {
                    "name": cluster.name,
                    "description": cluster.description,
                    "stale": stale,
                    # mensagem genérica; o detalhe fica no log do servidor
                    "error": "sem dados do kube-state-metrics" if snap and snap.error else None,
                    "partial": bool(snap and snap.partial_errors),
                    "truncated": bool(snap and snap.truncated),
                    # só diz se o inventário liga ações neste cluster (nunca qual credencial)
                    "actions": cluster.credential is not None,
                    "workloads": workloads,
                }
            )
        return out

    def counts(self) -> dict[str, int]:
        out = dict.fromkeys(("ok", "warning", "critical", "down", "unknown"), 0)
        for n in self.inventory.nodes:
            out[self.node(n.name).status] += 1
        return out

    def view(
        self,
        visible: set[str],
        now: float | None = None,
        can_view_group: Callable[[str], bool] | None = None,
    ) -> dict[str, Any]:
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
            "clusters": [] if can_view_group is None else self.clusters_view(can_view_group, now),
        }
