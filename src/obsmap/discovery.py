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
from datetime import UTC, datetime
from typing import Any

import yaml

from obsmap.datasources.base import DatasourceError
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.inventory import Inventory

log = logging.getLogger("obsmap.discovery")


class DiscoveryError(Exception):
    """Pedido de trecho inválido, com status HTTP sugerido."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


MAX_DISCOVERED = 500
MAX_SNIPPET = 50  # alvos por trecho de YAML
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

    async def current(self, now: float | None = None) -> DiscoveryResult:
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

    async def snippet(self, instances: list[str]) -> dict[str, Any]:
        """Trecho de YAML para promover alvos ao inventário. Não escreve nada: uma pessoa revisa
        e cola no inventory.yaml. Só aceita instâncias da última leitura (o navegador não
        consegue gerar trecho para um alvo qualquer)."""
        from obsmap.prometheus_import import build_inventory, fetch_targets

        if not instances or len(instances) > MAX_SNIPPET:
            raise DiscoveryError(400, f"escolha de 1 a {MAX_SNIPPET} alvos")
        if len(set(instances)) != len(instances):
            raise DiscoveryError(400, "alvos repetidos")
        async with self._lock:
            current = {d.instance for d in self._result.items}
        unknown = [i for i in instances if i not in current]
        if unknown:
            raise DiscoveryError(404, "alvo fora da última leitura dos descobertos")
        try:
            targets, os_ids, windows, nodenames = await fetch_targets(self.prometheus)
        except DatasourceError as exc:
            log.warning("descoberta: falha ao montar o trecho", extra={"error": str(exc)})
            raise DiscoveryError(502, "Prometheus indisponível") from None
        wanted = set(instances) - self.managed()  # pode ter entrado no inventário no meio
        chosen = [t for t in targets if t.instance in wanted]
        if not chosen:
            raise DiscoveryError(404, "os alvos não aparecem mais no Prometheus")
        inv = self.inventory
        data, _ = build_inventory(
            chosen, os_ids, windows, nodenames, reserved={n.name for n in inv.nodes}
        )
        new_groups = {g: v for g, v in data["groups"].items() if g not in inv.groups}
        # o inventário atual com o trecho colado continua válido (nomes, grupos)
        Inventory.model_validate(
            {
                "groups": {**{k: g.model_dump() for k, g in inv.groups.items()}, **new_groups},
                "nodes": [n.model_dump() for n in inv.nodes] + data["nodes"],
            }
        )
        found = {n["labels"]["instance"] for n in data["nodes"]}
        return {
            "yaml": render_snippet(new_groups, data["nodes"]),
            "nodes": [n["name"] for n in data["nodes"]],
            "new_groups": sorted(new_groups),
            "missing": [i for i in instances if i not in found],
        }


def render_snippet(groups: dict[str, Any], nodes: list[dict[str, Any]]) -> str:
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    header = (
        f"# Gerado pelo painel (Descobertos, não gerenciados) em {when}.\n"
        "# REVISE antes de colar no inventory.yaml: ele é a allowlist do painel.\n"
        "# Os grupos novos vão em `groups:` e os nós em `nodes:` (junte com o que já existe).\n"
        "# Nenhum nó tem `credential`: aparecem no mapa e não executam até alguém configurar.\n\n"
    )
    body: dict[str, Any] = {"groups": groups} if groups else {}
    body["nodes"] = nodes
    return header + yaml.safe_dump(body, sort_keys=False, allow_unicode=True, width=100)
