"""Fontes de dados de saúde da infraestrutura."""

from __future__ import annotations

from mapainfra.config import Settings
from mapainfra.datasources.base import Datasource


def build_datasource(settings: Settings) -> Datasource | None:
    if settings.prometheus.url:
        from mapainfra.datasources.prometheus import PrometheusDatasource

        return PrometheusDatasource(settings.prometheus)
    return None
