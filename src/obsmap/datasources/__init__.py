"""Fontes de dados de saúde da infraestrutura."""

from __future__ import annotations

from obsmap.config import Settings
from obsmap.datasources.base import Datasource


def build_datasource(settings: Settings) -> Datasource | None:
    if settings.prometheus.url:
        from obsmap.datasources.prometheus import PrometheusDatasource

        return PrometheusDatasource(settings.prometheus)
    if settings.zabbix.url:
        from obsmap.datasources.zabbix import ZabbixDatasource

        return ZabbixDatasource(settings.zabbix)
    return None
