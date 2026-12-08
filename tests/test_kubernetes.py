from __future__ import annotations

from collections.abc import Collection
from typing import Any

import httpx
import pytest

from obsmap import kubernetes as k8s
from obsmap.config import PrometheusSettings
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.inventory import Cluster

CLUSTER = Cluster(
    name="k8s-demo",
    selector={"cluster": "demo"},
    namespaces={"loja": "web", "pagamentos": "pag"},
)
Q = k8s.queries(CLUSTER)
BASE = {"cluster": "demo"}


def _s(value: float = 1, **labels: str) -> dict[str, Any]:
    return {"metric": {**BASE, **labels}, "value": [1700000000.0, str(value)]}


def _containers(ns: str, pod: str, *names: str) -> list[dict[str, Any]]:
    return [_s(1, namespace=ns, pod=pod, container=c) for c in names]


SERIES: dict[str, list[dict[str, Any]]] = {
    "deploy_desired": [
        _s(3, namespace="loja", deployment="checkout"),
        _s(2, namespace="loja", deployment="vitrine"),
        _s(2, namespace="pagamentos", deployment="api"),
        # o Prometheus devolveu algo fora da allowlist: precisa ser ignorado
        _s(2, namespace="kube-system", deployment="coredns"),
    ],
    "deploy_available": [
        _s(2, namespace="loja", deployment="checkout"),
        _s(2, namespace="loja", deployment="vitrine"),
        _s(0, namespace="pagamentos", deployment="api"),
        _s(2, namespace="kube-system", deployment="coredns"),
    ],
    "sts_desired": [_s(1, namespace="loja", statefulset="redis")],
    "sts_available": [_s(1, namespace="loja", statefulset="redis")],
    "rs_owner": [
        _s(1, namespace="loja", replicaset="checkout-7d9", owner_name="checkout"),
        _s(1, namespace="loja", replicaset="vitrine-5c4", owner_name="vitrine"),
        _s(1, namespace="pagamentos", replicaset="api-6b8", owner_name="api"),
    ],
    "pod_owner": [
        *(
            _s(
                1,
                namespace="loja",
                pod=f"checkout-7d9-{x}",
                owner_kind="ReplicaSet",
                owner_name="checkout-7d9",
            )
            for x in "abc"
        ),
        _s(
            1,
            namespace="loja",
            pod="vitrine-5c4-a",
            owner_kind="ReplicaSet",
            owner_name="vitrine-5c4",
        ),
        _s(1, namespace="loja", pod="redis-0", owner_kind="StatefulSet", owner_name="redis"),
        _s(1, namespace="loja", pod="backup-28870", owner_kind="Job", owner_name="backup"),
        _s(
            1,
            namespace="pagamentos",
            pod="api-6b8-a",
            owner_kind="ReplicaSet",
            owner_name="api-6b8",
        ),
    ],
    "pod_phase": [
        _s(1, namespace="loja", pod="checkout-7d9-a", phase="Running"),
        _s(1, namespace="loja", pod="checkout-7d9-b", phase="Running"),
        _s(1, namespace="loja", pod="checkout-7d9-c", phase="Running"),
        _s(1, namespace="loja", pod="vitrine-5c4-a", phase="Running"),
        _s(1, namespace="loja", pod="redis-0", phase="Running"),
        _s(1, namespace="pagamentos", pod="api-6b8-a", phase="Pending"),
    ],
    "pod_info": [_s(1, namespace="loja", pod="checkout-7d9-b", node="worker-2")],
    "ready": [
        *_containers("loja", "checkout-7d9-a", "app", "istio-proxy"),
        _s(0, namespace="loja", pod="checkout-7d9-b", container="app"),
        _s(1, namespace="loja", pod="checkout-7d9-b", container="istio-proxy"),
        *_containers("loja", "checkout-7d9-c", "app", "istio-proxy"),
        *_containers("loja", "vitrine-5c4-a", "app"),
        *_containers("loja", "redis-0", "redis", "exporter"),
    ],
    "waiting": [
        _s(1, namespace="loja", pod="checkout-7d9-b", container="app", reason="CrashLoopBackOff"),
        _s(1, namespace="pagamentos", pod="api-6b8-a", container="api", reason="ContainerCreating"),
    ],
    "terminated": [
        _s(1, namespace="loja", pod="checkout-7d9-b", container="app", reason="OOMKilled"),
    ],
    "restarts": [
        _s(17, namespace="loja", pod="checkout-7d9-b", container="app"),
        _s(2, namespace="loja", pod="redis-0", container="exporter"),
    ],
    "restarts_recent": [
        _s(4.2, namespace="loja", pod="checkout-7d9-b", container="app"),
        _s(2, namespace="loja", pod="redis-0", container="exporter"),
    ],
    "cpu": [_s(0.25, namespace="loja", pod="vitrine-5c4-a", container="app")],
    "memory": [_s(123456789, namespace="loja", pod="vitrine-5c4-a", container="app")],
}

ALERTS = [
    {
        "labels": {
            **BASE,
            "alertname": "KubePodCrashLooping",
            "namespace": "loja",
            "pod": "checkout-7d9-b",
            "severity": "warning",
        },
        "annotations": {"summary": "checkout em CrashLoop"},
        "state": "firing",
    },
    {
        "labels": {
            **BASE,
            "alertname": "KubeDeploymentReplicasMismatch",
            "namespace": "pagamentos",
            "deployment": "api",
            "severity": "critical",
        },
        "state": "firing",
    },
    {  # fora da allowlist
        "labels": {**BASE, "alertname": "X", "namespace": "kube-system", "pod": "coredns-1"},
        "state": "firing",
    },
    {  # outro cluster
        "labels": {
            "cluster": "prod",
            "alertname": "Y",
            "namespace": "loja",
            "deployment": "vitrine",
        },
        "state": "firing",
    },
]


def _source(
    series: dict[str, list[dict[str, Any]]] | None = None,
    fail: Collection[str] = (),
) -> tuple[k8s.KubeSource, list[str]]:
    series = SERIES if series is None else series
    by_query = {Q[k]: k for k in Q}
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/alerts":
            return httpx.Response(200, json={"status": "success", "data": {"alerts": ALERTS}})
        query = request.url.params["query"]
        seen.append(query)
        key = by_query.get(query)
        if key in fail:
            return httpx.Response(500)
        result = series.get(key or "", [])
        return httpx.Response(
            200,
            json={"status": "success", "data": {"resultType": "vector", "result": result}},
        )

    prom = PrometheusDatasource(
        PrometheusSettings(url="http://prom.interno:9090"), transport=httpx.MockTransport(handler)
    )
    return k8s.KubeSource(prom, [CLUSTER]), seen


async def _workloads(**kw: Any) -> dict[str, k8s.Workload]:
    source, _ = _source(**kw)
    snaps, _ = await source.fetch()
    return {w.id: w for w in snaps["k8s-demo"].workloads}


def test_consultas_usam_seletor_e_allowlist() -> None:
    for promql in Q.values():
        assert 'cluster="demo"' in promql
        assert 'namespace=~"loja|pagamentos"' in promql
    assert 'container!="POD"' in Q["cpu"]


async def test_workloads_pods_e_containers() -> None:
    ws = await _workloads()
    assert sorted(ws) == [
        "k8s-demo/loja/deployment/checkout",
        "k8s-demo/loja/deployment/vitrine",
        "k8s-demo/loja/statefulset/redis",
        "k8s-demo/pagamentos/deployment/api",
    ]  # kube-system ficou de fora; o Job também (B.1 só mostra workloads)
    checkout = ws["k8s-demo/loja/deployment/checkout"]
    assert (checkout.desired, checkout.available, checkout.group) == (3, 2, "web")
    assert checkout.pod_count == 3
    bad = checkout.pods[0]  # pod com problema vem primeiro
    assert bad.name == "checkout-7d9-b" and bad.node == "worker-2"
    app = next(c for c in bad.containers if c.name == "app")
    assert app.ready is False and app.waiting_reason == "CrashLoopBackOff"
    assert (app.restarts, app.restarts_recent, app.last_terminated_reason) == (17, 4, "OOMKilled")
    assert [a.name for a in checkout.alerts] == ["KubePodCrashLooping"]

    vitrine = ws["k8s-demo/loja/deployment/vitrine"]
    c = vitrine.pods[0].containers[0]
    assert c.cpu_cores == 0.25 and c.memory_bytes == 123456789
    assert vitrine.alerts == ()  # o alerta era de outro cluster


async def test_classificacao() -> None:
    ws = await _workloads()
    status = {k.split("/", 1)[1]: k8s.classify(w) for k, w in ws.items()}

    st, reasons = status["loja/deployment/checkout"]
    assert st == "warning"
    assert "2/3 réplicas disponíveis" in reasons
    assert "container app em CrashLoopBackOff (pod checkout-7d9-b)" in reasons
    assert reasons[-1] == "alerta KubePodCrashLooping"  # causa concreta primeiro

    st, reasons = status["loja/statefulset/redis"]  # erro só no sidecar
    assert st == "warning"
    assert reasons == ["container exporter reiniciou 2x em 15m (pod redis-0)"]

    assert status["loja/deployment/vitrine"] == ("ok", [])
    assert status["pagamentos/deployment/api"] == ("down", ["nenhuma réplica disponível (0/2)"])


def test_alerta_critico_e_sem_dados() -> None:
    from obsmap.datasources.base import Alert

    w = k8s.Workload(
        "c",
        "ns",
        "deployment",
        "x",
        "g",
        desired=2,
        available=2,
        alerts=(Alert("Boom", "firing", "critical"),),
    )
    assert k8s.classify(w) == ("critical", ["alerta Boom"])
    assert k8s.classify(k8s.Workload("c", "ns", "deployment", "x", "g"))[0] == "unknown"
    zero = k8s.Workload("c", "ns", "deployment", "x", "g", desired=0, available=0)
    assert k8s.classify(zero) == ("ok", [])  # escalado para zero não é incidente


async def test_sem_cadvisor_nao_e_erro() -> None:
    source, _ = _source(fail={"cpu", "memory"})
    snaps, _ = await source.fetch()
    snap = snaps["k8s-demo"]
    assert snap.error is None and snap.partial_errors == []
    vitrine = next(w for w in snap.workloads if w.name == "vitrine")
    assert vitrine.pods[0].containers[0].cpu_cores is None


async def test_sem_kube_state_metrics_e_erro_do_cluster() -> None:
    source, _ = _source(fail={"deploy_desired"})
    snaps, _ = await source.fetch()
    assert snaps["k8s-demo"].error and snaps["k8s-demo"].workloads == []


async def test_falha_parcial_registrada() -> None:
    source, _ = _source(fail={"waiting"})
    snaps, _ = await source.fetch()
    assert [e.split(":")[0] for e in snaps["k8s-demo"].partial_errors] == ["waiting"]


async def test_limite_de_workloads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(k8s, "MAX_WORKLOADS", 2)
    source, _ = _source()
    snaps, _ = await source.fetch()
    assert len(snaps["k8s-demo"].workloads) == 2 and snaps["k8s-demo"].truncated


async def test_limite_de_pods(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(k8s, "MAX_PODS", 1)
    ws = await _workloads()
    checkout = ws["k8s-demo/loja/deployment/checkout"]
    assert len(checkout.pods) == 1 and checkout.pod_count == 3
    assert checkout.pods[0].name == "checkout-7d9-b"  # o pior fica
