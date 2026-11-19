"""Fonte de dados Prometheus (API HTTP /api/v1/query e /api/v1/alerts).

As consultas são fixas no servidor: o navegador nunca envia PromQL. Cada consulta
agrega por `instance` e o casamento com o inventário é feito em Python, comparando o
valor do label com `labels.instance` do nó; nada do inventário é interpolado em PromQL.
"""

from __future__ import annotations

import asyncio
import json
import math
import ssl
from dataclasses import dataclass
from typing import Any

import httpx

from mapainfra.config import PrometheusSettings
from mapainfra.datasources.base import Alert, DatasourceError, NodeMetrics, Snapshot
from mapainfra.inventory import Node

MAX_RESPONSE_BYTES = 8 * 1024 * 1024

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


class PrometheusDatasource:
    name = "prometheus"

    def __init__(
        self,
        settings: PrometheusSettings,
        queries: Queries | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.settings = settings
        self.queries = queries or Queries()
        self.label = settings.instance_label
        headers = {"Accept": "application/json"}
        if settings.token_file:
            token = settings.token_file.read_text(encoding="utf-8").strip()
            headers["Authorization"] = f"Bearer {token}"
        verify: ssl.SSLContext | bool = settings.verify_tls
        if settings.ca_file and settings.verify_tls:
            verify = ssl.create_default_context(cafile=str(settings.ca_file))
        self._client = httpx.AsyncClient(
            base_url=settings.url,
            headers=headers,
            timeout=settings.timeout_s,
            verify=verify,
            follow_redirects=False,  # redirecionar levaria o token para outro host
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    # --- HTTP ------------------------------------------------------------------------

    async def _get(self, path: str, params: dict[str, str] | None = None) -> Any:
        try:
            async with self._client.stream("GET", path, params=params) as resp:
                if resp.status_code != 200:
                    raise DatasourceError(f"HTTP {resp.status_code} em {path}")
                body = bytearray()
                async for chunk in resp.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise DatasourceError(f"resposta de {path} grande demais")
        except httpx.HTTPError as exc:
            raise DatasourceError(f"{type(exc).__name__} em {path}") from exc
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise DatasourceError(f"JSON inválido em {path}") from exc
        if not isinstance(payload, dict) or payload.get("status") != "success":
            raise DatasourceError(f"resposta sem sucesso em {path}")
        return payload.get("data")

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

    async def alerts(self) -> dict[str, list[Alert]]:
        data = await self._get("/api/v1/alerts")
        out: dict[str, list[Alert]] = {}
        for raw in (data or {}).get("alerts", []):
            labels = raw.get("labels", {}) or {}
            ann = raw.get("annotations", {}) or {}
            instance = labels.get(self.label)
            state = raw.get("state")
            if instance is None or state not in ("firing", "pending"):
                continue
            out.setdefault(instance, []).append(
                Alert(
                    name=str(labels.get("alertname", "?"))[:200],
                    state=state,
                    severity=str(labels.get("severity", "none"))[:50],
                    summary=str(ann.get("summary", ""))[:500],
                    description=str(ann.get("description", ""))[:1000],
                    active_at=raw.get("activeAt"),
                )
            )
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
