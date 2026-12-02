"""Zabbix FALSO para testar o mapa sem um servidor Zabbix (só biblioteca padrão).

Responde host.get, item.get e trigger.get em /api_jsonrpc.php, no formato da API do Zabbix,
para os nós do inventário de exemplo (o host técnico é o nome do nó). Aceita qualquer token
Bearer, mas exige que ele venha no cabeçalho. Controle o estado como no Prometheus falso:

    python tools/fake_zabbix.py                     # escuta em 127.0.0.1:9098
    python tools/fake_ctl.py zabbix down web-02     # agente indisponível + trigger "high"
    python tools/fake_ctl.py zabbix up web-02
    python tools/fake_ctl.py zabbix disk db-01 93
    python tools/fake_ctl.py zabbix reset
    navegador: http://127.0.0.1:9098/control/down/web-02

Não use em produção: é só uma ferramenta de desenvolvimento.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

DEFAULT = {
    "web-01": {"up": 1, "cpu": 23.0, "memory": 41.0, "disk": 37.0},
    "web-02": {"up": 1, "cpu": 31.0, "memory": 48.0, "disk": 52.0},
    "db-01": {"up": 1, "cpu": 12.0, "memory": 66.0, "disk": 71.0},
    "win-01": {"up": 1, "cpu": 8.0, "memory": 58.0, "disk": 44.0},
    "app-01": {"up": 1, "cpu": 37.0, "memory": 52.0, "disk": 29.0},
    "cache-01": {"up": 1, "cpu": 6.0, "memory": 34.0, "disk": 18.0},
}
# Nomes no estilo dos templates oficiais ("Linux by Zabbix agent").
AGENT_DOWN = "Linux: Zabbix agent is not available (for 3m)"
HIGH_CPU = "Linux: High CPU utilization (over 90% for 5m)"
DISK_LOW = "Linux: /: Disk space is critically low (used > 90%)"

_lock = threading.Lock()
_state: dict[str, dict[str, float]] = {}
_since: dict[tuple[str, str], int] = {}


def reset() -> None:
    with _lock:
        _state.clear()
        _state.update({k: dict(v) for k, v in DEFAULT.items()})
        _since.clear()


def _hostid(name: str) -> str:
    return str(1000 + list(DEFAULT).index(name))


# Para `obsmap import-zabbix`: grupos, templates e interfaces de cada host.
CATALOG = {
    "web-01": (["Infra/Web", "Linux servers"], ["Linux by Zabbix agent", "Nginx by Zabbix agent"]),
    "web-02": (["Infra/Web", "Linux servers"], ["Linux by Zabbix agent", "Nginx by Zabbix agent"]),
    "db-01": (["Infra/Bancos"], ["Linux by Zabbix agent", "PostgreSQL by Zabbix agent 2"]),
    "win-01": (["Infra/Windows"], ["Windows by Zabbix agent"]),
    "app-01": (["Infra/Aplicação", "Discovered hosts"], ["Linux by Zabbix agent"]),
    "cache-01": (["Infra/Aplicação"], ["Linux by Zabbix agent", "Redis by Zabbix agent 2"]),
}


def _host_import(params: dict[str, Any]) -> list[dict[str, Any]]:
    groups_key = "hostgroups" if "selectHostGroups" in params else "groups"
    out = []
    with _lock:
        for i, name in enumerate(_state):
            groups, templates = CATALOG[name]
            out.append(
                {
                    "hostid": _hostid(name),
                    "host": name,
                    "name": name.upper(),
                    groups_key: [{"name": g} for g in groups],
                    "parentTemplates": [{"name": t} for t in templates],
                    "interfaces": [
                        {
                            "type": "1",
                            "main": "1",
                            "useip": "1",
                            "ip": f"192.0.2.{20 + i}",
                            "dns": "",
                        }
                    ],
                }
            )
    return out


def _host_get(params: dict[str, Any]) -> list[dict[str, Any]]:
    if "filter" not in params:  # consulta do import (todos os hosts monitorados)
        return _host_import(params)
    wanted = set(params.get("filter", {}).get("host", []))
    with _lock:
        return [
            {
                "hostid": _hostid(name),
                "host": name,
                "status": "0",
                "active_available": "0",
                "interfaces": [{"type": "1", "available": "1" if v["up"] else "2"}],
            }
            for name, v in _state.items()
            if name in wanted
        ]


def _item_get(params: dict[str, Any]) -> list[dict[str, Any]]:
    ids = set(params.get("hostids", []))
    now = str(int(time.time()))
    out = []
    with _lock:
        for name, v in _state.items():
            hid = _hostid(name)
            if hid not in ids:
                continue
            # agente fora: os itens param de atualizar (o painel descarta valor velho)
            clock = now if v["up"] else str(int(time.time()) - 3600)
            for key, metric in (
                ("system.cpu.util", "cpu"),
                ("vm.memory.utilization", "memory"),
                ("vfs.fs.dependent.size[/,pused]", "disk"),
            ):
                out.append({"hostid": hid, "key_": key, "lastvalue": str(v[metric]),
                            "lastclock": clock})  # fmt: skip
    return out


def _trigger_get(params: dict[str, Any]) -> list[dict[str, Any]]:
    ids = set(params.get("hostids", []))
    out = []
    active: set[tuple[str, str]] = set()
    with _lock:
        for name, v in _state.items():
            hid = _hostid(name)
            if hid not in ids:
                continue
            problems = []
            if not v["up"]:
                problems.append((AGENT_DOWN, "4"))
            else:
                if v["cpu"] > 90:
                    problems.append((HIGH_CPU, "2"))
                if v["disk"] > 90:
                    problems.append((DISK_LOW, "3"))
            for desc, priority in problems:
                key = (name, desc)
                active.add(key)
                _since.setdefault(key, int(time.time()))
                out.append({
                    "triggerid": str(abs(hash(key)) % 100000),
                    "description": desc,
                    "priority": priority,
                    "lastchange": str(_since[key]),
                    "comments": "",
                    "hosts": [{"hostid": hid}],
                })  # fmt: skip
        for key in list(_since):
            if key not in active:
                del _since[key]
    return out


METHODS = {"host.get": _host_get, "item.get": _item_get, "trigger.get": _trigger_get}


class Handler(BaseHTTPRequestHandler):
    def _json(self, code: int, body: Any) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        if urlsplit(self.path).path.rstrip("/").split("/")[-1] != "api_jsonrpc.php":
            return self._json(404, {"error": "not found"})
        length = min(int(self.headers.get("Content-Length") or 0), 1_000_000)
        req = json.loads(self.rfile.read(length) or b"{}")
        rid = req.get("id")
        if req.get("method") == "apiinfo.version":  # no Zabbix real, chamado sem token
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": "7.0.0-falso"})
        if not (self.headers.get("Authorization") or "").startswith("Bearer "):
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32602, "message": "Invalid params.", "data": "Not authorized."}})  # fmt: skip
        fn = METHODS.get(req.get("method", ""))
        if fn is None:
            return self._json(200, {"jsonrpc": "2.0", "id": rid, "error": {
                "code": -32601, "message": "Method not found."}})  # fmt: skip
        return self._json(200, {"jsonrpc": "2.0", "id": rid, "result": fn(req.get("params", {}))})

    def do_GET(self) -> None:
        parts = [p for p in urlsplit(self.path).path.split("/") if p]
        if parts[:1] == ["control"]:
            return self._control(parts[1:])
        self._json(404, {"error": "not found"})

    def _control(self, args: list[str]) -> None:
        if args == ["reset"]:
            reset()
        elif args == ["state"]:
            pass
        elif len(args) >= 2 and args[0] in {"down", "up", "cpu", "memory", "disk"}:
            if args[1] not in _state:
                return self._json(404, {"error": f"host desconhecido: {args[1]}"})
            with _lock:
                if args[0] in {"down", "up"}:
                    _state[args[1]]["up"] = 1 if args[0] == "up" else 0
                else:
                    try:
                        _state[args[1]][args[0]] = max(0.0, min(100.0, float(args[2])))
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
    ap = argparse.ArgumentParser(description="Zabbix falso para desenvolvimento")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9098)
    args = ap.parse_args()
    reset()
    try:
        server = Server((args.host, args.port), Handler)
    except OSError as exc:
        raise SystemExit(
            f"porta {args.port} ocupada ({exc.strerror}). Já tem outro falso rodando? "
            "Feche o outro terminal (Ctrl+C) e rode de novo."
        ) from None
    print(f"Zabbix falso em http://{args.host}:{args.port} (Ctrl+C para sair)")
    print(f"Controle: http://{args.host}:{args.port}/control/down/web-02")
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()


if __name__ == "__main__":
    main()
