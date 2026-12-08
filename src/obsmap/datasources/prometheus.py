"""Fonte de dados Prometheus (API HTTP /api/v1/query e /api/v1/alerts).

As consultas são fixas no servidor: o navegador nunca envia PromQL. Cada consulta
agrega pelo label de instância (`instance`, ou OBSMAP_PROMETHEUS_INSTANCE_LABEL) e o
casamento com o inventário é feito em Python, comparando o valor do label com
`labels.instance` do nó; nada do inventário é interpolado em PromQL.

O padrão serve para node_exporter (Linux) e windows_exporter. Quem não tem esses
exporters troca a consulta de cada métrica por configuração (OBSMAP_PROMETHEUS_QUERY_*):
por exemplo, `up` vindo do blackbox_exporter, sem instalar nada nos servidores.
"""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import dataclass, fields, replace
from typing import Any

import httpx

from obsmap.config import PrometheusSettings
from obsmap.datasources.base import Alert, CpuHistory, DatasourceError, NodeMetrics, Snapshot
from obsmap.datasources.http import MAX_RESPONSE_BYTES, make_client, request_json
from obsmap.inventory import Node

__all__ = ["MAX_RESPONSE_BYTES", "PrometheusDatasource", "Queries"]

_FS_EXCLUDE = 'fstype!~"tmpfs|devtmpfs|squashfs|ramfs|nsfs|fuse.*|autofs|proc|sysfs"'
_WIN_VOL = 'volume!~"HarddiskVolume.*"'


@dataclass(frozen=True)
class Queries:
    """PromQL padrão para node_exporter (Linux) e windows_exporter. Tudo agregado por instance."""

    up: str = "min by (instance) (up)"
    cpu: str = (
        '100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[2m])))'
        " or "
        '100 * (1 - avg by (instance) (rate(windows_cpu_time_total{mode="idle"}[2m])))'
    )
    memory: str = (
        "100 * (1 - max by (instance) (node_memory_MemAvailable_bytes)"
        " / max by (instance) (node_memory_MemTotal_bytes))"
        " or "
        "100 * (1 - max by (instance) (windows_memory_available_bytes)"
        " / max by (instance) (windows_memory_physical_total_bytes))"
        " or "
        "100 * (1 - max by (instance) (windows_os_physical_memory_free_bytes)"
        " / max by (instance) (windows_cs_physical_memory_bytes))"
    )
    disk: str = (
        f"100 * max by (instance) (1 - node_filesystem_avail_bytes{{{_FS_EXCLUDE}}}"
        f" / node_filesystem_size_bytes{{{_FS_EXCLUDE}}})"
        " or "
        f"100 * max by (instance) (1 - windows_logical_disk_free_bytes{{{_WIN_VOL}}}"
        f" / windows_logical_disk_size_bytes{{{_WIN_VOL}}})"
    )

    @classmethod
    def for_settings(cls, settings: PrometheusSettings) -> Queries:
        """Padrão agregado pelo label configurado, com as consultas personalizadas por cima."""
        base = cls()
        label = settings.instance_label
        if label != "instance":
            base = cls(
                **{
                    f.name: getattr(base, f.name).replace("by (instance)", f"by ({label})")
                    for f in fields(cls)
                }
            )
        return replace(base, **settings.custom_queries())


class PrometheusDatasource:
    name = "prometheus"

    def __init__(
        self,
        settings: PrometheusSettings,
        queries: Queries | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.queries = queries or Queries.for_settings(settings)
        self.label = settings.instance_label
        headers = {"Accept": "application/json"}
        if settings.token_file:
            token = settings.token_file.read_text(encoding="utf-8").strip()
            headers["Authorization"] = f"Bearer {token}"
        self._client = make_client(
            settings.url,
            headers,
            settings.timeout_s,
            settings.verify_tls,
            settings.ca_file,
            transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    # --- HTTP ------------------------------------------------------------------------

    async def _get(self, path: str, params: dict[str, str] | None = None) -> Any:
        payload = await request_json(self._client, "GET", path, params=params)
        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise DatasourceError(f"resposta sem sucesso em {path}")
        return payload.get("data")

    async def vector(self, promql: str) -> list[tuple[dict[str, str], float]]:
        """Consulta instantânea: (labels, valor) de cada série; NaN e infinito ficam de fora."""
        data = await self._get("/api/v1/query", {"query": promql})
        if not isinstance(data, dict) or data.get("resultType") != "vector":
            raise DatasourceError("consulta não devolveu um vetor")
        out: list[tuple[dict[str, str], float]] = []
        for item in data.get("result", []):
            metric = item.get("metric") if isinstance(item, dict) else None
            try:
                value = float(item["value"][1])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
            if not isinstance(metric, dict) or math.isnan(value) or math.isinf(value):
                continue
            out.append(({str(k): str(v) for k, v in metric.items()}, value))
        return out

    async def series(self, promql: str) -> list[dict[str, str]]:
        """Labels de cada série de uma consulta instantânea (usado pelo import-prometheus)."""
        data = await self._get("/api/v1/query", {"query": promql})
        if not isinstance(data, dict) or data.get("resultType") != "vector":
            raise DatasourceError("consulta não devolveu um vetor")
        out: list[dict[str, str]] = []
        for item in data.get("result", []):
            metric = item.get("metric") if isinstance(item, dict) else None
            if isinstance(metric, dict):
                out.append({str(k): str(v) for k, v in metric.items()})
        return out

    async def query(self, promql: str) -> dict[str, float]:
        """Executa uma consulta instantânea e devolve {valor do label instance: valor}."""
        data = await self._get("/api/v1/query", {"query": promql})
        if not isinstance(data, dict) or data.get("resultType") != "vector":
            raise DatasourceError("consulta não devolveu um vetor")
        out: dict[str, float] = {}
        for item in data.get("result", []):
            instance = item.get("metric", {}).get(self.label)
            try:
                value = float(item["value"][1])
            except (KeyError, IndexError, TypeError, ValueError):
                continue
            if instance is None or math.isnan(value) or math.isinf(value):
                continue
            # várias séries para a mesma instance: fica o pior caso
            out[instance] = max(value, out.get(instance, value))
        return out

    async def query_range(
        self, promql: str, start: float, end: float, step_s: int
    ) -> dict[str, dict[float, float]]:
        """Consulta de intervalo: {valor do label instance: {timestamp: valor}}."""
        params = {
            "query": promql,
            "start": f"{start:.0f}",
            "end": f"{end:.0f}",
            "step": str(step_s),
        }
        data = await self._get("/api/v1/query_range", params)
        if not isinstance(data, dict) or data.get("resultType") != "matrix":
            raise DatasourceError("consulta de intervalo não devolveu uma matriz")
        out: dict[str, dict[float, float]] = {}
        for item in data.get("result", []):
            instance = item.get("metric", {}).get(self.label)
            values = item.get("values")
            if instance is None or not isinstance(values, list):
                continue
            series = out.setdefault(instance, {})
            for pair in values:
                try:
                    ts, value = float(pair[0]), float(pair[1])
                except (IndexError, TypeError, ValueError):
                    continue
                if math.isnan(value) or math.isinf(value):
                    continue
                series[ts] = max(value, series.get(ts, value))  # pior caso, como em query()
        return out

    async def cpu_history(
        self, nodes: list[Node], minutes: int, step_s: int, now: float | None = None
    ) -> CpuHistory:
        """CPU dos últimos `minutes`, um ponto a cada `step_s` (consulta fixa, como as outras)."""
        now = time.time() if now is None else now
        end = math.floor(now / step_s) * step_s
        start = end - minutes * 60
        slots = minutes * 60 // step_s + 1
        series = await self.query_range(self.queries.cpu, start, end, step_s)
        out: CpuHistory = {}
        for node in nodes:
            points = series.get(node.labels.get(self.label, ""), {})
            if not points:
                continue
            row: list[float | None] = [None] * slots
            for ts, value in points.items():
                i = round((ts - start) / step_s)
                if 0 <= i < slots:
                    row[i] = round(value, 1)
            out[node.name] = row
        return out

    async def active_alerts(self) -> list[tuple[dict[str, str], Alert]]:
        """Alertas disparando ou pendentes, com os labels de cada um."""
        data = await self._get("/api/v1/alerts")
        out: list[tuple[dict[str, str], Alert]] = []
        for raw in (data or {}).get("alerts", []):
            labels = raw.get("labels", {}) or {}
            ann = raw.get("annotations", {}) or {}
            state = raw.get("state")
            if state not in ("firing", "pending"):
                continue
            alert = Alert(
                name=str(labels.get("alertname", "?"))[:200],
                state=state,
                severity=str(labels.get("severity", "none"))[:50],
                summary=str(ann.get("summary", ""))[:500],
                description=str(ann.get("description", ""))[:1000],
                active_at=raw.get("activeAt"),
                source=self.name,
            )
            out.append(({str(k): str(v) for k, v in labels.items()}, alert))
        return out

    async def alerts(self) -> dict[str, list[Alert]]:
        out: dict[str, list[Alert]] = {}
        for labels, alert in await self.active_alerts():
            instance = labels.get(self.label)
            if instance is not None:
                out.setdefault(instance, []).append(alert)
        return out

    # --- Datasource ----------------------------------------------------------------------

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        up_r, cpu_r, mem_r, disk_r, alerts_r = await asyncio.gather(
            self.query(self.queries.up),
            self.query(self.queries.cpu),
            self.query(self.queries.memory),
            self.query(self.queries.disk),
            self.alerts(),
            return_exceptions=True,
        )
        if isinstance(up_r, BaseException):
            raise DatasourceError(str(up_r)) from up_r

        errors: list[str] = []

        def ok(result: Any, what: str) -> Any:
            if isinstance(result, BaseException):
                errors.append(f"{what}: {result}")
                return {}
            return result

        cpu, mem, disk = ok(cpu_r, "cpu"), ok(mem_r, "memória"), ok(disk_r, "disco")
        alerts = ok(alerts_r, "alertas")

        metrics: dict[str, NodeMetrics] = {}
        for node in nodes:
            instance = node.labels.get(self.label)
            if instance is None:
                metrics[node.name] = NodeMetrics()
                continue
            up = up_r.get(instance)
            metrics[node.name] = NodeMetrics(
                up=None if up is None else up >= 1,
                cpu_pct=_round(cpu.get(instance)),
                memory_pct=_round(mem.get(instance)),
                disk_pct=_round(disk.get(instance)),
                alerts=alerts.get(instance, []),
            )
        return Snapshot(metrics, errors)


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 1)
