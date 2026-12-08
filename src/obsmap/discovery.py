"""Descobertos, não gerenciados: alvos do Prometheus que o inventário não lista.

Descobrir serve para MOSTRAR; para AGIR, o alvo continua precisando estar no inventário:
- só o admin vê (alvo descoberto não tem grupo, então o RBAC por grupo não se aplica);
- nada aqui vira alvo de runbook, "estou vendo" ou manutenção: o executor só aceita o
  inventário, e esta lista nunca entra nele;
- "promover" gera um trecho de YAML para uma pessoa revisar e colar (o painel nunca escreve
  o inventário: uma sessão de admin roubada ou um rótulo forjado no Prometheus não amplia a
  allowlist sozinho).

Custo: uma consulta a `up` (mais os alertas) no máximo a cada `ttl_s`, só quando alguém pede,
com teto de `MAX_DISCOVERED` alvos. Rótulos vindos do Prometheus são texto não confiável:
cortados no tamanho e só exibidos.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from obsmap.datasources.base import DatasourceError
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.inventory import Inventory

log = logging.getLogger("obsmap.discovery")

MAX_DISCOVERED = 500
MAX_TEXT = 200  # instância maior que isso é ignorada (não dá para referenciar com segurança)
TTL_S = 60.0


@dataclass(frozen=True)
class Discovered:
    instance: str
    job: str
    up: bool
    alerts: int = 0  # alertas disparados com esta instância

    def to_dict(self) -> dict[str, Any]:
        return {"instance": self.instance, "job": self.job, "up": self.up, "alerts": self.alerts}


@dataclass
class DiscoveryResult:
    items: list[Discovered] = field(default_factory=list)
    total: int = 0  # descobertos antes do teto
    error: str | None = None  # detalhe só no log; o navegador recebe mensagem genérica
    partial: bool = False  # alertas indisponíveis
    at: float | None = None  # última leitura com sucesso

    @property
    def truncated(self) -> bool:
        return self.total > len(self.items)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": True,
            "items": [d.to_dict() for d in self.items],
            "total": self.total,
            "truncated": self.truncated,
            "error": "Prometheus indisponível" if self.error else None,
            "partial": self.partial,
            "updated_at": self.at,
        }


class DiscoveryService:
    def __init__(
        self, prometheus: PrometheusDatasource, inventory: Inventory, ttl_s: float = TTL_S
    ) -> None:
        self.prometheus = prometheus
        self.inventory = inventory
        self.ttl_s = ttl_s
        self._result = DiscoveryResult()
        self._tried_at: float | None = None
        self._lock = asyncio.Lock()

    @property
    def label(self) -> str:
        return self.prometheus.label

    def managed(self) -> set[str]:
        """Instâncias que algum nó do inventário já usa (o que liga o nó ao Prometheus)."""
        return {i for n in self.inventory.nodes if (i := n.labels.get(self.label)) is not None}

    async def aclose(self) -> None:
        await self.prometheus.aclose()

    async def list(self, now: float | None = None) -> DiscoveryResult:
        """Do cache; consulta o Prometheus no máximo a cada `ttl_s` (também depois de erro)."""
        async with self._lock:
            now = time.time() if now is None else now
            if self._tried_at is None or now - self._tried_at >= self.ttl_s:
                self._tried_at = now
                await self._refresh(now)
            return self._result

    async def _refresh(self, now: float) -> None:
        try:
            rows = await self.prometheus.vector("up")
        except DatasourceError as exc:
            log.warning("descoberta: falha ao consultar up", extra={"error": str(exc)})
            self._result.error = str(exc)
            return
        partial = False
        firing: dict[str, int] = {}
        try:
            for labels, alert in await self.prometheus.active_alerts():
                inst = labels.get(self.label)
                if inst is not None and alert.state == "firing":
                    firing[inst] = firing.get(inst, 0) + 1
        except DatasourceError as exc:
            log.warning("descoberta: falha ao consultar alertas", extra={"error": str(exc)})
            partial = True
        managed = self.managed()
        found: dict[str, Discovered] = {}
        # um alvo em vários jobs aparece uma vez (o primeiro job em ordem alfabética)
        for labels, value in sorted(
            rows, key=lambda r: (r[0].get("job", ""), r[0].get(self.label, ""))
        ):
            inst = labels.get(self.label)
            if not inst or len(inst) > MAX_TEXT or inst in managed or inst in found:
                continue
            found[inst] = Discovered(
                instance=inst,
                job=labels.get("job", "")[:MAX_TEXT],
                up=value >= 1,
                alerts=firing.get(inst, 0),
            )
        # os que pedem atenção primeiro (fora do ar, com alerta), depois por job e instância
        items = sorted(found.values(), key=lambda d: (d.up, -d.alerts, d.job, d.instance))
        self._result = DiscoveryResult(
            items=items[:MAX_DISCOVERED], total=len(items), partial=partial, at=now
        )
