from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from obsmap.config import ConfigError, PrometheusSettings
from obsmap.datasources.base import DatasourceError
from obsmap.datasources.prometheus import MAX_RESPONSE_BYTES, PrometheusDatasource, Queries
from obsmap.inventory import Node

Q = Queries()


def _node(name: str, instance: str | None, os: str = "linux") -> Node:
    labels = {"instance": instance} if instance else {}
    return Node(name=name, group="g", os=os, address="x", credential="c", labels=labels)  # type: ignore[arg-type]


NODES = [
    _node("web-01", "web-01:9100"),
    _node("web-02", "web-02:9100"),
    _node("win-01", "win-01:9182", "windows"),
    _node("sem-label", None),
]


def _vector(pairs: dict[str, str]) -> dict[str, Any]:
    return {
        "status": "success",
        "data": {
            "resultType": "vector",
            "result": [
                {"metric": {"instance": i}, "value": [1700000000.0, v]} for i, v in pairs.items()
            ],
        },
    }


ALERTS = {
    "status": "success",
    "data": {
        "alerts": [
            {
                "labels": {
                    "alertname": "InstanceDown",
                    "instance": "web-02:9100",
                    "severity": "critical",
                },
                "annotations": {"summary": "web-02 fora"},
                "state": "firing",
                "activeAt": "2026-11-19T10:00:00Z",
            },
            {
                "labels": {
                    "alertname": "HighCPU",
                    "instance": "web-01:9100",
                    "severity": "warning",
                },
                "annotations": {},
                "state": "pending",
            },
            {"labels": {"alertname": "SemInstance"}, "state": "firing"},
            {"labels": {"alertname": "Resolvido", "instance": "web-01:9100"}, "state": "inactive"},
        ]
    },
}

RESPONSES: dict[str, dict[str, Any]] = {
    Q.up: _vector({"web-01:9100": "1", "web-02:9100": "0", "win-01:9182": "1"}),
    Q.cpu: _vector({"web-01:9100": "42.123", "win-01:9182": "NaN"}),
    Q.memory: _vector({"web-01:9100": "55.55"}),
    Q.disk: _vector({"web-01:9100": "91.04", "outro:9100": "10"}),
}


def _transport(
    overrides: dict[str, Callable[[], httpx.Response]] | None = None,
    seen: list[httpx.Request] | None = None,
) -> httpx.MockTransport:
    overrides = overrides or {}

    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        if request.url.path == "/api/v1/alerts":
            if "alerts" in overrides:
                return overrides["alerts"]()
            return httpx.Response(200, json=ALERTS)
        assert request.url.path == "/api/v1/query"
        q = request.url.params["query"]
        for key, fn in overrides.items():
            if key != "alerts" and getattr(Q, key) == q:
                return fn()
        return httpx.Response(200, json=RESPONSES[q])

    return httpx.MockTransport(handler)


def _ds(transport: httpx.MockTransport, **kw: Any) -> PrometheusDatasource:
    return PrometheusDatasource(
        PrometheusSettings(url="http://prom:9090", **kw), transport=transport
    )


async def test_mapeia_metricas_e_alertas_por_instance() -> None:
    ds = _ds(_transport())
    snap = await ds.fetch(NODES)
    await ds.aclose()
    web1, web2, win, sem = (snap.metrics[n] for n in ("web-01", "web-02", "win-01", "sem-label"))
    assert web1.up is True and web1.cpu_pct == 42.1 and web1.memory_pct == 55.5
    assert web1.disk_pct == 91.0
    assert [a.name for a in web1.alerts] == ["HighCPU"] and web1.alerts[0].state == "pending"
    assert web2.up is False and web2.cpu_pct is None
    assert web2.alerts[0].severity == "critical" and web2.alerts[0].summary == "web-02 fora"
    assert win.up is True and win.cpu_pct is None  # NaN vira "sem dado"
    assert sem.up is None
    assert snap.partial_errors == []


async def test_falha_no_up_derruba_a_consulta() -> None:
    ds = _ds(_transport({"up": lambda: httpx.Response(503)}))
    with pytest.raises(DatasourceError, match="503"):
        await ds.fetch(NODES)


async def test_falha_em_metrica_secundaria_e_parcial() -> None:
    ds = _ds(
        _transport(
            {
                "cpu": lambda: httpx.Response(200, text="não é json"),
                "alerts": lambda: httpx.Response(500),
            }
        )
    )
    snap = await ds.fetch(NODES)
    assert snap.metrics["web-01"].up is True
    assert snap.metrics["web-01"].cpu_pct is None
    assert snap.metrics["web-02"].alerts == []
    assert len(snap.partial_errors) == 2


async def test_resposta_sem_sucesso_e_grande_demais() -> None:
    ds = _ds(_transport({"up": lambda: httpx.Response(200, json={"status": "error"})}))
    with pytest.raises(DatasourceError):
        await ds.fetch(NODES)
    big = b'{"status":"success","data":"' + b"x" * (MAX_RESPONSE_BYTES + 10) + b'"}'
    ds = _ds(_transport({"up": lambda: httpx.Response(200, content=big)}))
    with pytest.raises(DatasourceError, match="grande demais"):
        await ds.fetch(NODES)


async def test_erro_de_rede_vira_datasource_error() -> None:
    def boom() -> httpx.Response:
        raise httpx.ConnectError("recusado")

    ds = _ds(_transport({"up": boom}))
    with pytest.raises(DatasourceError, match="ConnectError"):
        await ds.fetch(NODES)


async def test_token_enviado_como_bearer(tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text("abc123\n")
    seen: list[httpx.Request] = []
    ds = PrometheusDatasource(
        PrometheusSettings(url="https://prom.exemplo", token_file=token),
        transport=_transport(seen=seen),
    )
    await ds.fetch(NODES)
    assert all(r.headers["authorization"] == "Bearer abc123" for r in seen)


async def test_nao_segue_redirect() -> None:
    def redirect() -> httpx.Response:
        return httpx.Response(302, headers={"location": "https://outro.exemplo/"})

    ds = _ds(_transport({"up": redirect}))
    with pytest.raises(DatasourceError, match="302"):
        await ds.fetch(NODES)


async def test_label_de_instance_configuravel() -> None:
    body = {
        "status": "success",
        "data": {"resultType": "vector", "result": [{"metric": {"host": "a"}, "value": [0, "1"]}]},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("alerts"):
            return httpx.Response(200, json={"status": "success", "data": {"alerts": []}})
        return httpx.Response(200, content=json.dumps(body))

    node = Node(name="n", group="g", os="linux", address="x", credential="c", labels={"host": "a"})
    ds = PrometheusDatasource(
        PrometheusSettings(url="http://p", instance_label="host"),
        transport=httpx.MockTransport(handler),
    )
    snap = await ds.fetch([node])
    assert snap.metrics["n"].up is True


@pytest.mark.parametrize(
    "kw",
    [
        {"url": "ftp://prom"},
        {"url": "http://user:senha@prom:9090"},
        {"url": "http://prom:9090", "token_file": Path("t")},  # token em http
        {"url": "http://prom", "timeout_s": 0},
    ],
)
def test_configuracao_invalida(kw: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        PrometheusSettings(**kw).validate()


# --- consultas configuráveis (sem node_exporter) ---------------------------------------------


def test_consultas_padrao_seguem_o_label_configurado() -> None:
    q = Queries.for_settings(PrometheusSettings(instance_label="host"))
    for promql in (q.up, q.cpu, q.memory, q.disk):
        assert "by (host)" in promql and "by (instance)" not in promql
    assert Queries.for_settings(PrometheusSettings()) == Queries()


def test_consulta_personalizada_substitui_so_a_sua_metrica() -> None:
    up = 'min by (instance) (probe_success{job="blackbox-icmp"})'
    q = Queries.for_settings(PrometheusSettings(query_up=f"  {up}\n", query_cpu=" "))
    assert q.up == up  # espaços em volta não contam
    assert q.cpu == Queries().cpu  # vazio = padrão
    assert q.memory == Queries().memory


async def test_up_vindo_do_blackbox_sem_node_exporter() -> None:
    """Sem exporter nos servidores: up do blackbox; CPU/memória/disco ficam "sem dado"."""
    up = 'min by (instance) (probe_success{job="blackbox-icmp"})'
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/alerts":
            return httpx.Response(200, json={"status": "success", "data": {"alerts": []}})
        q = request.url.params["query"]
        asked.append(q)
        if q == up:
            return httpx.Response(200, json=_vector({"web-01:9100": "1", "web-02:9100": "0"}))
        return httpx.Response(200, json=_vector({}))  # nenhum node_exporter

    ds = _ds(httpx.MockTransport(handler), query_up=up)
    snap = await ds.fetch(NODES)
    await ds.aclose()
    assert up in asked
    assert snap.metrics["web-01"].up is True and snap.metrics["web-02"].up is False
    assert snap.metrics["web-01"].cpu_pct is None


@pytest.mark.parametrize(
    ("kw", "msg"),
    [
        ({"instance_label": "host name"}, "nome de label"),
        ({"query_cpu": "x" * 4001}, "QUERY_CPU passa de"),
        ({"query_up": "up\x00"}, "caractere de controle"),
    ],
)
def test_consultas_invalidas_recusadas(kw: dict[str, str], msg: str) -> None:
    with pytest.raises(ConfigError, match=msg):
        PrometheusSettings(url="http://prom:9090", **kw).validate()


def test_consultas_lidas_do_ambiente(monkeypatch: pytest.MonkeyPatch) -> None:
    from obsmap.config import load_settings

    monkeypatch.setenv("OBSMAP_PROMETHEUS_QUERY_DISK", "max by (instance) (meu_disco)")
    assert load_settings().prometheus.custom_queries() == {"disk": "max by (instance) (meu_disco)"}
