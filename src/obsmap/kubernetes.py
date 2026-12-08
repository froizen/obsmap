"""Kubernetes só leitura: workloads, pods e containers a partir do kube-state-metrics.

Nada é consultado na API do cluster. Tudo vem do Prometheus que já coleta o
kube-state-metrics (e, se houver, o cAdvisor para CPU e memória). O inventário diz quais
namespaces aparecem e a qual grupo cada um pertence; o resto é descoberto a cada ciclo.

Segurança:
- as consultas são fixas no servidor; o seletor do cluster e os namespaces já foram
  validados no inventário (caracteres seguros), então não há como injetar PromQL;
- o que volta do Prometheus é filtrado de novo em Python pela allowlist de namespaces;
- limites de workloads por cluster e de pods por workload, para um cluster grande não
  derrubar o painel nem o navegador.
"""

from __future__ import annotations

import asyncio
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

from obsmap.datasources.base import Alert, DatasourceError
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.inventory import Cluster

WorkloadKind = Literal["deployment", "statefulset", "daemonset"]
Status = Literal["ok", "warning", "critical", "down", "unknown"]

MAX_WORKLOADS = 500  # por cluster
MAX_PODS = 50  # mostrados por workload (a contagem continua certa)
MAX_TEXT = 253  # nomes vindos do Prometheus (nome DNS do Kubernetes tem até 253)
RESTART_WINDOW = "15m"

# Motivos de espera que indicam problema (ContainerCreating e PodInitializing são normais).
BAD_WAITING = frozenset(
    {
        "CrashLoopBackOff",
        "ImagePullBackOff",
        "ErrImagePull",
        "InvalidImageName",
        "CreateContainerConfigError",
        "CreateContainerError",
        "RunContainerError",
    }
)
CRITICAL_SEVERITIES = frozenset({"critical", "page", "disaster", "high"})

# Rótulo do kube-state-metrics que identifica o workload em cada tipo.
_KIND_LABEL: dict[WorkloadKind, str] = {
    "deployment": "deployment",
    "statefulset": "statefulset",
    "daemonset": "daemonset",
}
_OWNER_KIND: dict[str, WorkloadKind] = {"StatefulSet": "statefulset", "DaemonSet": "daemonset"}


def _text(value: str | None) -> str:
    return (value or "")[:MAX_TEXT]


@dataclass(frozen=True)
class Container:
    name: str
    ready: bool | None = None
    waiting_reason: str | None = None
    last_terminated_reason: str | None = None
    restarts: int = 0
    restarts_recent: int = 0
    cpu_cores: float | None = None
    memory_bytes: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ready": self.ready,
            "waiting_reason": self.waiting_reason,
            "last_terminated_reason": self.last_terminated_reason,
            "restarts": self.restarts,
            "restarts_recent": self.restarts_recent,
            "cpu_cores": None if self.cpu_cores is None else round(self.cpu_cores, 3),
            "memory_bytes": None if self.memory_bytes is None else round(self.memory_bytes),
        }


@dataclass(frozen=True)
class Pod:
    name: str
    phase: str | None = None
    node: str | None = None
    containers: tuple[Container, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "phase": self.phase,
            "node": self.node,
            "containers": [c.to_dict() for c in self.containers],
        }


@dataclass(frozen=True)
class Workload:
    cluster: str
    namespace: str
    kind: WorkloadKind
    name: str
    group: str
    desired: int | None = None
    available: int | None = None
    pods: tuple[Pod, ...] = ()
    pod_count: int = 0
    alerts: tuple[Alert, ...] = ()

    @property
    def id(self) -> str:
        """Identificador estável no painel: cluster/namespace/tipo/nome."""
        return f"{self.cluster}/{self.namespace}/{self.kind}/{self.name}"


def classify(w: Workload) -> tuple[Status, list[str]]:
    """Status do workload e motivos legíveis, na mesma escala dos nós do mapa."""
    if w.desired is None or w.available is None:
        return "unknown", ["sem dados de réplicas no kube-state-metrics"]
    if w.desired > 0 and w.available == 0:
        return "down", [f"nenhuma réplica disponível (0/{w.desired})"]
    firing = [a for a in w.alerts if a.state == "firing"]
    critical = [a for a in firing if a.severity.lower() in CRITICAL_SEVERITIES]
    if critical:
        return "critical", [f"alerta {a.name}" for a in critical]
    # a causa concreta (pod, container) vem primeiro: é ela que aparece no cartão, que já
    # mostra as réplicas numa linha própria; depois réplicas e alertas
    reasons: list[str] = []
    for pod in w.pods:
        if pod.phase in ("Pending", "Failed", "Unknown"):
            reasons.append(f"pod {pod.name} em {pod.phase}")
        for c in pod.containers:
            if c.waiting_reason in BAD_WAITING:
                reasons.append(f"container {c.name} em {c.waiting_reason} (pod {pod.name})")
            elif c.restarts_recent > 0:
                why = (
                    f", último motivo {c.last_terminated_reason}"
                    if c.last_terminated_reason
                    else ""
                )
                reasons.append(
                    f"container {c.name} reiniciou {c.restarts_recent}x em "
                    f"{RESTART_WINDOW} (pod {pod.name}{why})"
                )
    if w.available < w.desired:
        reasons.append(f"{w.available}/{w.desired} réplicas disponíveis")
    reasons += [f"alerta {a.name}" for a in firing]
    if reasons:
        return "warning", reasons
    return "ok", []


@dataclass
class ClusterSnapshot:
    workloads: list[Workload] = field(default_factory=list)
    truncated: bool = False  # passou de MAX_WORKLOADS: só os primeiros aparecem
    error: str | None = None  # sem dados do kube-state-metrics (detalhe vai só para o log)
    partial_errors: list[str] = field(default_factory=list)


def _selector(cluster: Cluster, extra: str = "") -> str:
    """Matchers do cluster: seletor + allowlist de namespaces (valores já validados)."""
    parts = [f'{k}="{v}"' for k, v in sorted(cluster.selector.items())]
    parts.append('namespace=~"' + "|".join(sorted(cluster.namespaces)) + '"')
    if extra:
        parts.append(extra)
    return "{" + ", ".join(parts) + "}"


def queries(cluster: Cluster) -> dict[str, str]:
    """PromQL fixo por cluster. Chaves estáveis, usadas também pelo Prometheus falso."""
    s = _selector(cluster)
    c = _selector(cluster, 'container!="", container!="POD"')
    rs = _selector(cluster, 'owner_kind="Deployment"')
    return {
        "deploy_desired": f"kube_deployment_spec_replicas{s}",
        "deploy_available": f"kube_deployment_status_replicas_available{s}",
        "sts_desired": f"kube_statefulset_replicas{s}",
        "sts_available": f"kube_statefulset_status_replicas_ready{s}",
        "ds_desired": f"kube_daemonset_status_desired_number_scheduled{s}",
        "ds_available": f"kube_daemonset_status_number_available{s}",
        "rs_owner": f"kube_replicaset_owner{rs}",
        "pod_owner": f"kube_pod_owner{s}",
        "pod_phase": f"kube_pod_status_phase{s} == 1",
        "pod_info": f"kube_pod_info{s}",
        "ready": f"kube_pod_container_status_ready{s}",
        "waiting": f"kube_pod_container_status_waiting_reason{s} == 1",
        "terminated": f"kube_pod_container_status_last_terminated_reason{s} == 1",
        "restarts": f"kube_pod_container_status_restarts_total{s}",
        "restarts_recent": (
            f"increase(kube_pod_container_status_restarts_total{s}[{RESTART_WINDOW}])"
        ),
        "cpu": (
            f"sum by (namespace, pod, container) (rate(container_cpu_usage_seconds_total{c}[2m]))"
        ),
        "memory": (f"sum by (namespace, pod, container) (container_memory_working_set_bytes{c})"),
    }


# Consultas sem as quais não dá para montar o mapa do cluster.
_REQUIRED = ("deploy_desired", "deploy_available", "pod_owner")
# cAdvisor é opcional: sem ele, os containers aparecem sem CPU e memória.
_OPTIONAL_QUIET = ("cpu", "memory")


Rows = list[tuple[dict[str, str], float]]


class KubeSource:
    """Lê os clusters do inventário a partir do Prometheus (kube-state-metrics)."""

    name = "kubernetes"

    def __init__(self, prometheus: PrometheusDatasource, clusters: list[Cluster]) -> None:
        self.prometheus = prometheus
        self.clusters = clusters

    async def aclose(self) -> None:
        await self.prometheus.aclose()

    async def fetch(self) -> tuple[dict[str, ClusterSnapshot], list[tuple[dict[str, str], Alert]]]:
        """Um retrato por cluster e os alertas ativos (para casar com os workloads)."""
        try:
            alerts = await self.prometheus.active_alerts()
            alerts_error = None
        except DatasourceError as exc:
            alerts, alerts_error = [], str(exc)
        snaps = await asyncio.gather(*(self._cluster(c, alerts) for c in self.clusters))
        out = {c.name: s for c, s in zip(self.clusters, snaps, strict=True)}
        if alerts_error:
            for s in out.values():
                s.partial_errors.append(f"alertas: {alerts_error}")
        return out, alerts

    async def _cluster(
        self, cluster: Cluster, alerts: list[tuple[dict[str, str], Alert]]
    ) -> ClusterSnapshot:
        qs = queries(cluster)
        results = await asyncio.gather(
            *(self.prometheus.vector(q) for q in qs.values()), return_exceptions=True
        )
        rows: dict[str, Rows] = {}
        snap = ClusterSnapshot()
        for key, result in zip(qs, results, strict=True):
            if isinstance(result, BaseException):
                if key in _REQUIRED:
                    snap.error = f"{key}: {result}"
                elif key not in _OPTIONAL_QUIET:
                    snap.partial_errors.append(f"{key}: {result}")
                rows[key] = []
            else:
                # a allowlist vale de novo aqui, independente do que o Prometheus devolveu
                rows[key] = [
                    (labels, v)
                    for labels, v in result
                    if cluster.group_of(labels.get("namespace", "")) is not None
                ]
        if snap.error:
            return snap
        snap.workloads, snap.truncated = build_workloads(cluster, rows, alerts)
        return snap


def build_workloads(
    cluster: Cluster, rows: dict[str, Rows], alerts: list[tuple[dict[str, str], Alert]]
) -> tuple[list[Workload], bool]:
    """Junta as séries do kube-state-metrics em workloads com pods e containers."""
    Key = tuple[str, WorkloadKind, str]  # (namespace, tipo, nome)
    desired: dict[Key, int] = {}
    available: dict[Key, int] = {}
    sources: tuple[tuple[WorkloadKind, str, dict[Key, int]], ...] = (
        ("deployment", "deploy_desired", desired),
        ("deployment", "deploy_available", available),
        ("statefulset", "sts_desired", desired),
        ("statefulset", "sts_available", available),
        ("daemonset", "ds_desired", desired),
        ("daemonset", "ds_available", available),
    )
    for kind, row_key, dest in sources:
        label = _KIND_LABEL[kind]
        for labels, v in rows.get(row_key, []):
            if labels.get(label):
                dest[(labels["namespace"], kind, _text(labels[label]))] = int(v)

    # ReplicaSet -> Deployment, e pod -> workload
    rs_to_deploy = {
        (labels["namespace"], labels.get("replicaset", "")): labels.get("owner_name", "")
        for labels, _ in rows.get("rs_owner", [])
    }
    pod_workload: dict[tuple[str, str], Key] = {}
    for labels, _ in rows.get("pod_owner", []):
        ns, pod = labels["namespace"], labels.get("pod", "")
        owner_kind, owner = labels.get("owner_kind", ""), labels.get("owner_name", "")
        key: Key | None = None
        if owner_kind == "ReplicaSet" and (ns, owner) in rs_to_deploy:
            key = (ns, "deployment", _text(rs_to_deploy[(ns, owner)]))
        elif owner_kind in _OWNER_KIND:
            key = (ns, _OWNER_KIND[owner_kind], _text(owner))
        if key is not None and pod:
            pod_workload[(ns, pod)] = key  # Jobs e pods soltos ficam de fora no B.1

    def per_container(key: str) -> dict[tuple[str, str, str], float]:
        return {
            (labels["namespace"], labels.get("pod", ""), labels.get("container", "")): v
            for labels, v in rows.get(key, [])
        }

    def reason_per_container(key: str) -> dict[tuple[str, str, str], str]:
        return {
            (labels["namespace"], labels.get("pod", ""), labels.get("container", "")): _text(
                labels.get("reason")
            )
            for labels, _ in rows.get(key, [])
        }

    ready = per_container("ready")
    restarts = per_container("restarts")
    recent = per_container("restarts_recent")
    cpu = per_container("cpu")
    memory = per_container("memory")
    waiting = reason_per_container("waiting")
    terminated = reason_per_container("terminated")
    phase = {
        (labels["namespace"], labels.get("pod", "")): _text(labels.get("phase"))
        for labels, _ in rows.get("pod_phase", [])
    }
    pod_node = {
        (labels["namespace"], labels.get("pod", "")): _text(labels.get("node")) or None
        for labels, _ in rows.get("pod_info", [])
    }
    containers_of: dict[tuple[str, str], set[str]] = defaultdict(set)
    for ns, pod, container in (*ready, *restarts, *waiting):
        if container:
            containers_of[(ns, pod)].add(container)

    pods_of: dict[Key, list[Pod]] = defaultdict(list)
    for (ns, pod), key in sorted(pod_workload.items()):
        containers = tuple(
            Container(
                name=_text(c),
                ready=None if (k := (ns, pod, c)) not in ready else ready[k] >= 1,
                waiting_reason=waiting.get(k),
                last_terminated_reason=terminated.get(k),
                restarts=int(restarts.get(k, 0)),
                restarts_recent=round(recent.get(k, 0)),
                cpu_cores=cpu.get(k),
                memory_bytes=memory.get(k),
            )
            for c in sorted(containers_of[(ns, pod)])
        )
        pods_of[key].append(
            Pod(_text(pod), phase.get((ns, pod)), pod_node.get((ns, pod)), containers)
        )

    alerts_of: dict[Key, list[Alert]] = defaultdict(list)
    for labels, alert in alerts:
        ns = labels.get("namespace", "")
        if cluster.group_of(ns) is None:
            continue
        if any(labels.get(k) != v for k, v in cluster.selector.items()):
            continue
        target: Key | None = None
        for kind, label in _KIND_LABEL.items():
            if labels.get(label):
                target = (ns, kind, _text(labels[label]))
                break
        if target is None and labels.get("pod"):
            target = pod_workload.get((ns, labels["pod"]))
        if target is not None:
            alerts_of[target].append(alert)

    keys = sorted(set(desired) | set(available))
    truncated = len(keys) > MAX_WORKLOADS
    workloads = []
    for key in keys[:MAX_WORKLOADS]:
        ns, kind, name = key
        pods = pods_of.get(key, [])
        workloads.append(
            Workload(
                cluster=cluster.name,
                namespace=ns,
                kind=kind,
                name=name,
                group=cluster.namespaces[ns],
                desired=desired.get(key),
                available=available.get(key),
                pods=tuple(_worst_first(pods)[:MAX_PODS]),
                pod_count=len(pods),
                alerts=tuple(alerts_of.get(key, [])),
            )
        )
    return workloads, truncated


def pod_details(w: Workload) -> list[dict[str, Any]]:
    return [p.to_dict() for p in w.pods]


def _worst_first(pods: list[Pod]) -> list[Pod]:
    """Pods com problema primeiro: se a lista for cortada, o que importa aparece."""

    def score(p: Pod) -> int:
        bad = p.phase in ("Pending", "Failed", "Unknown") or any(
            c.waiting_reason in BAD_WAITING or c.restarts_recent > 0 or c.ready is False
            for c in p.containers
        )
        return 0 if bad else 1

    return sorted(pods, key=lambda p: (score(p), p.name))
