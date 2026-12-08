"""Fontes de dados de saúde da infraestrutura."""

from __future__ import annotations

from typing import TYPE_CHECKING

from obsmap.config import Settings
from obsmap.datasources.base import Datasource
from obsmap.inventory import Inventory

if TYPE_CHECKING:
    from obsmap.kubernetes import KubeSource


def build_sources(settings: Settings) -> list[Datasource]:
    """As fontes configuradas, na ordem de preferência para métricas (Prometheus primeiro)."""
    sources: list[Datasource] = []
    if settings.prometheus.url:
        from obsmap.datasources.prometheus import PrometheusDatasource

        sources.append(PrometheusDatasource(settings.prometheus))
    if settings.zabbix.url:
        from obsmap.datasources.zabbix import ZabbixDatasource

        sources.append(ZabbixDatasource(settings.zabbix))
    return sources


def build_datasource(settings: Settings) -> Datasource | None:
    """Nenhuma, uma, ou as duas mescladas por nó (ver composite.py)."""
    sources = build_sources(settings)
    if not sources:
        return None
    if len(sources) == 1:
        return sources[0]
    from obsmap.datasources.composite import CompositeDatasource

    return CompositeDatasource(sources)


def build_kube(settings: Settings, inventory: Inventory) -> KubeSource | None:
    """Clusters do inventário, lidos do mesmo Prometheus (kube-state-metrics)."""
    if not inventory.clusters or not settings.prometheus.url:
        return None
    from obsmap.datasources.prometheus import PrometheusDatasource
    from obsmap.kubernetes import KubeSource

    return KubeSource(PrometheusDatasource(settings.prometheus), list(inventory.clusters))
