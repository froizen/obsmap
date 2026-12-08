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

Não use em produção: é só uma ferramenta de desenvolvimento.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import threading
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
}

_lock = threading.Lock()
_state: dict[str, dict[str, float]] = {}
_since: dict[tuple[str, str], str] = {}


def reset() -> None:
    with _lock:
        _state.clear()
        _state.update({k: dict(v) for k, v in DEFAULT.items()})
        _since.clear()


# Para o `obsmap import-prometheus`: séries "cruas" com os labels que um Prometheus de
# verdade teria (job; ID da distro do node_exporter; windows_os_info no windows_exporter).
DISTRO = {
    "web-01": "ubuntu",
    "web-02": "debian",
    "db-01": "rocky",
    "app-01": "rocky",
    "cache-01": "alpine",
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
                    "job": "windows" if windows else "node",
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
            return self._json(200, _info(query) or _vector(_which(query)))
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
