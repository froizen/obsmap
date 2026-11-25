"""Instrumentação do próprio painel com OpenTelemetry.

- Métricas: SDK do OpenTelemetry exportando no formato Prometheus (porta separada,
  `OBSMAP_METRICS_PORT`), para a mesma stack que observa a infraestrutura observar o painel.
- Traces: spans por requisição HTTP, consulta à fonte de dados e execução. Exportados por
  OTLP/HTTP se `OTEL_EXPORTER_OTLP_ENDPOINT` (ou `..._TRACES_ENDPOINT`) estiver definido.
- Logs: JSON estruturado no stdout, com `trace_id`/`span_id` para correlacionar com os traces.

Os provedores são instâncias próprias (não globais) para os testes poderem criar vários.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from opentelemetry import trace
from opentelemetry.exporter.prometheus import PrometheusMetricReader
from opentelemetry.metrics import CallbackOptions, Observation
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace import Span, Status, StatusCode
from prometheus_client import CollectorRegistry

from obsmap import __version__

SERVICE_NAME = "obsmap"
LATENCY_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
RUN_BUCKETS = [0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600]

log = logging.getLogger("obsmap")


class Telemetry:
    def __init__(self, registry: CollectorRegistry | None = None, otlp: bool | None = None) -> None:
        self.registry = registry or CollectorRegistry()
        resource = Resource.create({"service.name": SERVICE_NAME, "service.version": __version__})
        self.meter_provider = MeterProvider(
            resource=resource,
            metric_readers=[PrometheusMetricReader(registry=self.registry)],
        )
        self.tracer_provider = TracerProvider(resource=resource)
        if otlp is None:
            otlp = bool(
                os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
                or os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
            )
        if otlp:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter

            self.tracer_provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
        self.tracer = self.tracer_provider.get_tracer("obsmap", __version__)
        meter = self.meter_provider.get_meter("obsmap", __version__)

        self.http_duration = meter.create_histogram(
            "http.server.request.duration",
            unit="s",
            description="Duração das requisições HTTP do painel",
            explicit_bucket_boundaries_advisory=LATENCY_BUCKETS,
        )
        self.datasource_duration = meter.create_histogram(
            "obsmap.datasource.query.duration",
            unit="s",
            description="Duração de cada atualização de saúde na fonte de dados",
            explicit_bucket_boundaries_advisory=LATENCY_BUCKETS,
        )
        self.runs = meter.create_counter(
            "obsmap.runs", unit="{run}", description="Execuções finalizadas, por ação e status"
        )
        self.verifications = meter.create_counter(
            "obsmap.run.verifications",
            unit="{run}",
            description="Verificações pós-runbook, por ação e resultado (passed/failed/...)",
        )
        self.run_duration = meter.create_histogram(
            "obsmap.run.duration",
            unit="s",
            description="Duração das execuções (do início ao fim)",
            explicit_bucket_boundaries_advisory=RUN_BUCKETS,
        )
        self.notifications = meter.create_counter(
            "obsmap.notifications",
            unit="{message}",
            description="Notificações por canal e resultado (ok, failed, dropped)",
        )
        self.logins = meter.create_counter(
            "obsmap.auth.logins", unit="{attempt}", description="Tentativas de login por resultado"
        )
        self._health_age: float | None = None
        self._node_status: dict[str, int] = {}
        meter.create_observable_gauge(
            "obsmap.health.data.age",
            callbacks=[self._observe_age],
            unit="s",
            description="Idade do último dado de saúde obtido com sucesso",
        )
        meter.create_observable_gauge(
            "obsmap.health.nodes",
            callbacks=[self._observe_nodes],
            unit="{node}",
            description="Quantidade de nós por status no mapa",
        )

    # --- gauges observáveis --------------------------------------------------------

    def set_health(self, last_success: float | None, counts: dict[str, int]) -> None:
        self._health_age = last_success
        self._node_status = dict(counts)

    def _observe_age(self, _options: CallbackOptions) -> Iterator[Observation]:
        if self._health_age is not None:
            yield Observation(max(0.0, time.time() - self._health_age))

    def _observe_nodes(self, _options: CallbackOptions) -> Iterator[Observation]:
        for status, n in self._node_status.items():
            yield Observation(n, {"status": status})

    # --- traces ------------------------------------------------------------------------

    @contextmanager
    def span(self, name: str, **attributes: Any) -> Iterator[Span]:
        with self.tracer.start_as_current_span(name, attributes=attributes) as span:
            try:
                yield span
            except Exception as exc:
                span.record_exception(exc)
                span.set_status(Status(StatusCode.ERROR, type(exc).__name__))
                raise

    def shutdown(self) -> None:
        self.tracer_provider.shutdown()
        self.meter_provider.shutdown()


# --- logs estruturados ---------------------------------------------------------------

_RESERVED = set(vars(logging.makeLogRecord({}))) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        out: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        ctx = trace.get_current_span().get_span_context()
        if ctx.is_valid:
            out["trace_id"] = format(ctx.trace_id, "032x")
            out["span_id"] = format(ctx.span_id, "016x")
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                out[key] = value
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, ensure_ascii=False, default=str)


def setup_logging(json_logs: bool = True, level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        JsonFormatter()
        if json_logs
        else logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    for name in ("obsmap", "uvicorn.error"):
        logger = logging.getLogger(name)
        logger.handlers[:] = [handler]
        logger.setLevel(level)
        logger.propagate = False
