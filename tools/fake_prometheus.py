"""Prometheus FALSO para testar o mapa sem Docker (só biblioteca padrão).

Responde /api/v1/query e /api/v1/alerts no formato do Prometheus, para as instâncias
do inventário de exemplo. Normalmente sobe junto com o Zabbix falso (tools/fake_sources.py).
Controle o estado com tools/fake_ctl.py ou pelo navegador:

    python tools/fake_prometheus.py                     # escuta em 127.0.0.1:9099
    python tools/fake_ctl.py prometheus down web-02     # derruba (up=0 + alerta crítico)
    python tools/fake_ctl.py prometheus up web-02       # volta
    python tools/fake_ctl.py prometheus cpu web-01 96   # CPU alta (alerta warning)
    python tools/fake_ctl.py prometheus reset
    navegador: http://127.0.0.1:9099/control/down/web-02

Também responde como um kube-state-metrics (cluster fictício, namespaces loja e
pagamentos, mais um kube-system que o inventário não libera):

    http://127.0.0.1:9099/control/k8s/crash/loja/checkout     # container em CrashLoopBackOff
    http://127.0.0.1:9099/control/k8s/sidecar/loja/vitrine    # só o sidecar reiniciando
    http://127.0.0.1:9099/control/k8s/down/pagamentos/api     # nenhuma réplica disponível
    http://127.0.0.1:9099/control/k8s/ok/loja/checkout        # volta ao normal

Não use em produção: é só uma ferramenta de desenvolvimento.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import re
import threading
import zlib
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

DEFAULT = {
    "web-01:9100": {"up": 1, "cpu": 23.0, "memory": 41.0, "disk": 37.0},
    "web-02:9100": {"up": 1, "cpu": 31.0, "memory": 48.0, "disk": 52.0},
    "db-01:9100": {"up": 1, "cpu": 12.0, "memory": 66.0, "disk": 71.0},
    "win-01:9182": {"up": 1, "cpu": 8.0, "memory": 58.0, "disk": 44.0},
    "app-01:9100": {"up": 1, "cpu": 37.0, "memory": 52.0, "disk": 29.0},
    "cache-01:9100": {"up": 1, "cpu": 6.0, "memory": 34.0, "disk": 18.0},
    # Alvos que o inventário de exemplo NÃO lista: aparecem para o admin em "Descobertos,
    # não gerenciados" (o painel só mostra; para agir, precisam entrar no inventário).
    "mon-01:9100": {"up": 1, "cpu": 14.0, "memory": 38.0, "disk": 22.0},
    "legado-01:9100": {"up": 0, "cpu": 0.0, "memory": 0.0, "disk": 0.0},
    "pg-02:9187": {"up": 1, "cpu": 9.0, "memory": 61.0, "disk": 47.0},
}
JOBS = {"pg-02:9187": "postgres"}  # job de cada alvo; padrão: node (ou windows na :9182)

_lock = threading.Lock()
_state: dict[str, dict[str, float]] = {}
_since: dict[tuple[str, str], str] = {}


# --- Kubernetes (kube-state-metrics + cAdvisor) ------------------------------------
# (namespace, nome) -> tipo, réplicas, containers (o primeiro é o principal, o resto sidecar)
K8S_DEFAULT: dict[tuple[str, str], dict[str, Any]] = {
    ("loja", "vitrine"): {
        "kind": "deployment",
        "replicas": 3,
        "containers": ["app", "istio-proxy"],
    },
    ("loja", "checkout"): {
        "kind": "deployment",
        "replicas": 2,
        "containers": ["app", "istio-proxy"],
    },
    ("loja", "redis"): {"kind": "statefulset", "replicas": 1, "containers": ["redis", "exporter"]},
    ("loja", "fluent-bit"): {"kind": "daemonset", "replicas": 3, "containers": ["fluent-bit"]},
    ("pagamentos", "api"): {"kind": "deployment", "replicas": 2, "containers": ["api"]},
    ("pagamentos", "worker"): {"kind": "deployment", "replicas": 1, "containers": ["worker"]},
    ("kube-system", "coredns"): {"kind": "deployment", "replicas": 2, "containers": ["coredns"]},
}
K8S_FAULTS = ("ok", "crash", "sidecar", "down")
# Depois de um rollout restart (ou de recriar o pod com defeito), o workload volta ao normal
# após este atraso, como os pods novos subindo num cluster de verdade.
K8S_HEAL_S = 4.0
_k8s: dict[tuple[str, str], dict[str, Any]] = {}


def reset() -> None:
    with _lock:
        _state.clear()
        _state.update({k: dict(v) for k, v in DEFAULT.items()})
        _since.clear()
        _k8s.clear()
        _k8s.update({k: {**v, "fault": "ok", "rev": 0, "salt": {}} for k, v in K8S_DEFAULT.items()})


def _crc(text: str) -> str:
    return f"{zlib.crc32(text.encode()):08x}"


def _hash(ns: str, name: str, w: dict[str, Any]) -> str:
    rev = w.get("rev", 0)
    return _crc(f"{ns}/{name}" if rev == 0 else f"{ns}/{name}#{rev}")


def _rs_name(ns: str, name: str, w: dict[str, Any]) -> str:
    """ReplicaSet atual de um Deployment (muda a cada rollout restart)."""
    return f"{name}-{_hash(ns, name, w)[:6]}"


def _pods(ns: str, name: str, w: dict[str, Any]) -> list[tuple[str, str]]:
    """(pod, nó) de cada réplica, com nomes no formato que o Kubernetes usa.

    `rev` muda a cada rollout restart (ReplicaSet novo) e `salt[i]` a cada vez que o pod i é
    recriado: o nome muda como num cluster de verdade."""
    h = _hash(ns, name, w)
    salt: dict[int, int] = w.get("salt", {})

    def suffix(i: int, default: str) -> str:
        # até 3 réplicas, o nome de sempre; além disso (depois de escalar), um hash próprio
        if salt.get(i):
            return _crc(f"{h}/{i}/{salt[i]}")[:5]
        return default if i < 3 else _crc(f"{h}/{i}")[:5]

    names = []
    for i in range(w["replicas"]):
        if w["kind"] == "statefulset":
            names.append(f"{name}-{i}")  # StatefulSet recria o pod com o mesmo nome
        elif w["kind"] == "daemonset":
            names.append(f"{name}-{suffix(i, h[i : i + 5])}")
        else:
            names.append(f"{_rs_name(ns, name, w)}-{suffix(i, h[i + 2 : i + 7])}")
    return [(pod, f"worker-{i % 3 + 1}") for i, pod in enumerate(names)]


# --- operações da API Kubernetes falsa (tools/fake_kube_api.py) -----------------------


def _heal_later(key: tuple[str, str], faults: tuple[str, ...]) -> None:
    def heal() -> None:
        with _lock:
            w = _k8s.get(key)
            if w is not None and w["fault"] in faults:
                w["fault"] = "ok"

    if K8S_HEAL_S <= 0:
        heal()
        return
    t = threading.Timer(K8S_HEAL_S, heal)
    t.daemon = True
    t.start()


def k8s_workload(ns: str, kind: str, name: str) -> dict[str, Any] | None:
    with _lock:
        w = _k8s.get((ns, name))
        return None if w is None or w["kind"] != kind else dict(w)


def k8s_restart(ns: str, kind: str, name: str) -> bool:
    """Rollout restart: pods novos (ReplicaSet novo) e, depois do atraso, sem defeito."""
    with _lock:
        w = _k8s.get((ns, name))
        if w is None or w["kind"] != kind:
            return False
        w["rev"] += 1
        w["salt"] = {}
    _heal_later((ns, name), ("crash", "sidecar", "down"))
    return True


def k8s_scale(ns: str, kind: str, name: str, replicas: int | None = None) -> int | None:
    """Réplicas atuais (e ajusta, se `replicas` vier). None se o workload não existe."""
    with _lock:
        w = _k8s.get((ns, name))
        if w is None or w["kind"] != kind:
            return None
        before = int(w["replicas"])
        if replicas is not None:
            w["replicas"] = max(0, min(20, replicas))
        return before


def k8s_find_pod(ns: str, pod: str) -> dict[str, Any] | None:
    """Pod pelo nome: dono (tipo e nome), ReplicaSet e UID (muda quando o pod é recriado)."""
    with _lock:
        for (wns, name), w in _k8s.items():
            if wns != ns:
                continue
            for i, (pname, node) in enumerate(_pods(ns, name, w)):
                if pname == pod:
                    rs = _rs_name(ns, name, w) if w["kind"] == "deployment" else ""
                    salt = w["salt"].get(i, 0)
                    return {
                        "kind": w["kind"],
                        "workload": name,
                        "replicaset": rs,
                        "index": i,
                        "node": node,
                        "uid": _crc(f"{ns}/{pname}/{w['rev']}/{salt}") + "-uid",
                    }
    return None


def k8s_replicaset_owner(ns: str, rs: str) -> str | None:
    with _lock:
        for (wns, name), w in _k8s.items():
            if wns == ns and w["kind"] == "deployment" and _rs_name(ns, name, w) == rs:
                return name
    return None


def k8s_delete_pod(ns: str, pod: str) -> bool:
    """Recria o pod (nome novo). Se era o pod com defeito, o workload sara depois do atraso."""
    found = k8s_find_pod(ns, pod)
    if found is None:
        return False
    key = (ns, found["workload"])
    with _lock:
        w = _k8s[key]
        w["salt"][found["index"]] = w["salt"].get(found["index"], 0) + 1
    if found["index"] == 0:
        _heal_later(key, ("crash", "sidecar"))
    return True


def _k8s_rows(metric: str) -> list[tuple[dict[str, str], float]] | None:
    """Séries de uma métrica do kube-state-metrics (ou do cAdvisor); None se não for uma."""
    rows: list[tuple[dict[str, str], float]] = []
    for (ns, name), w in _k8s.items():
        kind, fault, pods = w["kind"], w["fault"], _pods(ns, name, w)
        bad_pods = len(pods) if fault == "down" else min(1, len(pods)) if fault == "crash" else 0
        available = len(pods) - bad_pods
        label = {"namespace": ns, kind: name}
        totals = {
            "deployment": (
                "kube_deployment_spec_replicas",
                "kube_deployment_status_replicas_available",
            ),
            "statefulset": ("kube_statefulset_replicas", "kube_statefulset_status_replicas_ready"),
            "daemonset": (
                "kube_daemonset_status_desired_number_scheduled",
                "kube_daemonset_status_number_available",
            ),
        }[kind]
        if metric == totals[0]:
            rows.append((label, len(pods)))
        elif metric == totals[1]:
            rows.append((label, available))
        rs = _rs_name(ns, name, w) if kind == "deployment" else ""
        if metric == "kube_replicaset_owner" and kind == "deployment":
            rows.append(
                (
                    {
                        "namespace": ns,
                        "replicaset": rs,
                        "owner_kind": "Deployment",
                        "owner_name": name,
                    },
                    1,
                )
            )
        for i, (pod, node) in enumerate(pods):
            p = {"namespace": ns, "pod": pod}
            broken = i < bad_pods  # o primeiro pod é o que dá problema
            if metric == "kube_pod_owner":
                owner = (
                    ("ReplicaSet", rs)
                    if kind == "deployment"
                    else ("StatefulSet" if kind == "statefulset" else "DaemonSet", name)
                )
                rows.append(({**p, "owner_kind": owner[0], "owner_name": owner[1]}, 1))
            elif metric == "kube_pod_status_phase":
                rows.append(({**p, "phase": "Pending" if fault == "down" else "Running"}, 1))
            elif metric == "kube_pod_info":
                rows.append(({**p, "node": node}, 1))
            for j, c in enumerate(w["containers"]):
                pc = {**p, "container": c}
                main_broken = broken and j == 0
                sidecar_flaky = fault == "sidecar" and i == 0 and j == len(w["containers"]) - 1
                seed = zlib.crc32(f"{pod}/{c}".encode())
                if metric == "kube_pod_container_status_ready":
                    rows.append((pc, 0 if main_broken else 1))
                elif metric == "kube_pod_container_status_waiting_reason" and main_broken:
                    reason = "ImagePullBackOff" if fault == "down" else "CrashLoopBackOff"
                    rows.append(({**pc, "reason": reason}, 1))
                elif metric == "kube_pod_container_status_last_terminated_reason":
                    if main_broken and fault == "crash":
                        rows.append(({**pc, "reason": "OOMKilled"}, 1))
                    elif sidecar_flaky:
                        rows.append(({**pc, "reason": "Error"}, 1))
                elif metric == "kube_pod_container_status_restarts_total":
                    extra = 9 if (main_broken and fault == "crash") or sidecar_flaky else 0
                    rows.append((pc, seed % 3 + extra))
                elif metric == "restarts_recent":
                    recent = 4 if main_broken and fault == "crash" else 2 if sidecar_flaky else 0
                    rows.append((pc, recent))
                elif metric == "cpu" and not (broken and fault == "down"):
                    rows.append((pc, 0.02 + (seed % 300) / 1000))
                elif metric == "memory" and not (broken and fault == "down"):
                    rows.append((pc, (40 + seed % 400) * 1048576))
    known = {
        "kube_deployment_spec_replicas", "kube_deployment_status_replicas_available",
        "kube_statefulset_replicas", "kube_statefulset_status_replicas_ready",
        "kube_daemonset_status_desired_number_scheduled", "kube_daemonset_status_number_available",
        "kube_replicaset_owner", "kube_pod_owner", "kube_pod_status_phase", "kube_pod_info",
        "kube_pod_container_status_ready", "kube_pod_container_status_waiting_reason",
        "kube_pod_container_status_last_terminated_reason",
        "kube_pod_container_status_restarts_total", "restarts_recent", "cpu", "memory",
    }  # fmt: skip
    return rows if metric in known else None


def _k8s_query(query: str) -> dict[str, Any] | None:
    """Responde as consultas do obsmap/kubernetes.py, respeitando o filtro de namespace."""
    if "increase(kube_pod_container_status_restarts_total" in query:
        metric = "restarts_recent"
    elif "container_cpu_usage_seconds_total" in query:
        metric = "cpu"
    elif "container_memory_working_set_bytes" in query:
        metric = "memory"
    else:
        metric = query.split("{", 1)[0].strip()
    if not metric.startswith("kube_") and metric not in {"restarts_recent", "cpu", "memory"}:
        return None
    m = re.search(r'namespace=~"([^"]*)"', query)
    allowed = set(m.group(1).split("|")) if m else None
    with _lock:
        rows = _k8s_rows(metric)
    if rows is None:
        return None
    now = datetime.now(UTC).timestamp()
    result = [
        {"metric": labels, "value": [now, str(v)]}
        for labels, v in rows
        if allowed is None or labels["namespace"] in allowed
    ]
    return {"status": "success", "data": {"resultType": "vector", "result": result}}


def _k8s_alerts(active: set[tuple[str, str]]) -> list[dict[str, Any]]:
    out = []
    for (ns, name), w in _k8s.items():
        if w["fault"] not in ("crash", "down"):
            continue
        pod = _pods(ns, name, w)[0][0]
        alertname = "KubePodCrashLooping" if w["fault"] == "crash" else "KubePodNotReady"
        key = (f"{ns}/{pod}", alertname)
        _since.setdefault(key, datetime.now(UTC).isoformat())
        active.add(key)
        out.append(
            {
                "labels": {
                    "alertname": alertname,
                    "namespace": ns,
                    "pod": pod,
                    "severity": "warning",
                    "job": "kube-state-metrics",
                },
                "annotations": {"summary": f"{ns}/{pod}: {alertname}"},
                "state": "firing",
                "activeAt": _since[key],
                "value": "1",
            }
        )
    return out


# Para o `obsmap import-prometheus`: séries "cruas" com os labels que um Prometheus de
# verdade teria (job; ID da distro do node_exporter; windows_os_info no windows_exporter).
DISTRO = {
    "web-01": "ubuntu",
    "web-02": "debian",
    "db-01": "rocky",
    "app-01": "rocky",
    "cache-01": "alpine",
    "mon-01": "debian",
}


def _info(query: str) -> dict[str, Any] | None:
    now = datetime.now(UTC).timestamp()
    result = []
    with _lock:
        for inst in _state:
            host = inst.split(":")[0]
            windows = inst.endswith(":9182")
            labels: dict[str, str] | None = None
            if query == "up":
                labels = {
                    "__name__": "up",
                    "instance": inst,
                    "job": JOBS.get(inst, "windows" if windows else "node"),
                }
            elif query == "node_os_info" and host in DISTRO:
                labels = {"__name__": query, "instance": inst, "job": "node", "id": DISTRO[host]}
            elif query == "node_uname_info" and not windows:
                labels = {"__name__": query, "instance": inst, "job": "node", "nodename": host}
            elif query == "windows_os_info" and windows:
                labels = {
                    "__name__": query,
                    "instance": inst,
                    "job": "windows",
                    "product": "Microsoft Windows Server 2022 Standard",
                }
            if labels:
                value = str(_state[inst]["up"]) if query == "up" else "1"
                result.append({"metric": labels, "value": [now, value]})
    if query not in {"up", "node_os_info", "node_uname_info", "windows_os_info"}:
        return None
    return {"status": "success", "data": {"resultType": "vector", "result": result}}


def _instance(short: str) -> str | None:
    return next((k for k in _state if k == short or k.split(":")[0] == short), None)


def _vector(metric: str) -> dict[str, Any]:
    now = datetime.now(UTC).timestamp()
    result = []
    with _lock:
        for inst, v in _state.items():
            if metric != "up" and not v["up"]:
                continue  # alvo fora do ar não tem métricas
            result.append({"metric": {"instance": inst}, "value": [now, str(v[metric])]})
    return {"status": "success", "data": {"resultType": "vector", "result": result}}


def _matrix(metric: str, params: dict[str, list[str]]) -> dict[str, Any]:
    """query_range: série inventada em volta do valor atual (só para o gráfico do cartão)."""
    try:
        start = float(params["start"][0])
        end = float(params["end"][0])
        step = max(1.0, float(params["step"][0]))
    except (KeyError, IndexError, ValueError):
        return {"status": "error", "error": "start, end e step são obrigatórios"}
    result = []
    with _lock:
        for inst, v in _state.items():
            if metric != "up" and not v["up"]:
                continue
            seed = sum(map(ord, inst))
            values = []
            t = start
            while t <= end and len(values) < 11000:  # mesmo teto de pontos do Prometheus
                wave = 6 * math.sin(t / 97 + seed) + 3 * math.sin(t / 23 + seed * 2)
                value = max(0.0, min(100.0, v[metric] + wave))
                values.append([t, f"{value:.2f}"])
                t += step
            result.append({"metric": {"instance": inst}, "values": values})
    return {"status": "success", "data": {"resultType": "matrix", "result": result}}


def _alert(inst: str, name: str, severity: str, summary: str) -> dict[str, Any]:
    key = (inst, name)
    _since.setdefault(key, datetime.now(UTC).isoformat())
    return {
        "labels": {"alertname": name, "instance": inst, "severity": severity, "job": "node"},
        "annotations": {"summary": summary},
        "state": "firing",
        "activeAt": _since[key],
        "value": "1",
    }


def _alerts() -> dict[str, Any]:
    alerts = []
    with _lock:
        active: set[tuple[str, str]] = set()
        for inst, v in _state.items():
            host = inst.split(":")[0]
            if not v["up"]:
                alerts.append(_alert(inst, "InstanceDown", "critical", f"{host} fora do ar"))
                active.add((inst, "InstanceDown"))
                continue
            for metric, name, limit in (("cpu", "HighCPU", 85), ("disk", "DiskAlmostFull", 90)):
                if v[metric] > limit:
                    alerts.append(
                        _alert(inst, name, "warning", f"{host}: {metric} em {v[metric]:.0f}%")
                    )
                    active.add((inst, name))
        alerts.extend(_k8s_alerts(active))
        for key in list(_since):
            if key not in active:
                del _since[key]
    return {"status": "success", "data": {"alerts": alerts}}


def _which(query: str) -> str:
    if "cpu" in query:
        return "cpu"
    if "memory" in query.lower():
        return "memory"
    if "filesystem" in query or "logical_disk" in query:
        return "disk"
    return "up"


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, body: Any) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        parts = [p for p in url.path.split("/") if p]
        if url.path == "/api/v1/query":
            query = parse_qs(url.query).get("query", [""])[0]
            return self._json(200, _info(query) or _k8s_query(query) or _vector(_which(query)))
        if url.path == "/api/v1/query_range":
            params = parse_qs(url.query)
            return self._json(200, _matrix(_which(params.get("query", [""])[0]), params))
        if url.path == "/api/v1/alerts":
            return self._json(200, _alerts())
        if parts[:1] == ["control"]:
            return self._control(parts[1:])
        self._json(404, {"status": "error", "error": "not found"})

    def _control(self, args: list[str]) -> None:
        if args == ["reset"]:
            reset()
        elif args == ["state"]:
            pass
        elif args[:1] == ["k8s"]:
            if len(args) != 4 or args[1] not in K8S_FAULTS:
                return self._json(
                    400, {"error": "use /control/k8s/<ok|crash|sidecar|down>/<ns>/<nome>"}
                )
            with _lock:
                w = _k8s.get((args[2], args[3]))
                if w is None:
                    return self._json(404, {"error": f"workload desconhecido: {args[2]}/{args[3]}"})
                w["fault"] = args[1]
                return self._json(200, {f"{ns}/{n}": v["fault"] for (ns, n), v in _k8s.items()})
        elif len(args) >= 2 and args[0] in {"down", "up", "cpu", "memory", "disk"}:
            inst = _instance(args[1])
            if inst is None:
                return self._json(404, {"error": f"instância desconhecida: {args[1]}"})
            with _lock:
                if args[0] in {"down", "up"}:
                    _state[inst]["up"] = 1 if args[0] == "up" else 0
                else:
                    try:
                        _state[inst][args[0]] = max(0.0, min(100.0, float(args[2])))
                    except (IndexError, ValueError):
                        return self._json(400, {"error": "use /control/<métrica>/<nó>/<valor>"})
        else:
            return self._json(400, {"error": "comando inválido", "doc": __doc__})
        with _lock:
            return self._json(200, _state)

    def log_message(self, fmt: str, *args: Any) -> None:  # silencioso
        pass


class Server(ThreadingHTTPServer):
    """Sem SO_REUSEADDR: no Windows ele deixa dois processos escutarem na mesma porta, e um
    falso antigo continuaria respondendo no lugar do novo. Aqui, porta ocupada é erro."""

    allow_reuse_address = False


def main() -> None:
    ap = argparse.ArgumentParser(description="Prometheus falso para desenvolvimento")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9099)
    args = ap.parse_args()
    reset()
    try:
        server = Server((args.host, args.port), Handler)
    except OSError as exc:
        raise SystemExit(
            f"porta {args.port} ocupada ({exc.strerror}). Já tem outro falso rodando? "
            "Feche o outro terminal (Ctrl+C) e rode de novo."
        ) from None
    print(f"Prometheus falso em http://{args.host}:{args.port} (Ctrl+C para sair)")
    print(f"Controle: http://{args.host}:{args.port}/control/down/web-02")
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()


if __name__ == "__main__":
    main()
