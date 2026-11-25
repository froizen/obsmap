"""Fontes de dados de saúde da infraestrutura."""

from __future__ import annotations

from obsmap.config import Settings
from obsmap.datasources.base import Datasource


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
