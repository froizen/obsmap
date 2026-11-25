"""Fonte de dados Zabbix (API JSON-RPC, Zabbix 6.0+; testado contra o formato do 7.0).

Três chamadas por atualização, todas com parâmetros fixos no servidor (o navegador não
escolhe método nem filtro):

- `host.get`: o host existe, está monitorado e a disponibilidade das interfaces -> `up`;
- `item.get`: último valor de CPU, memória e uso de disco (chaves dos templates oficiais);
- `trigger.get`: triggers em estado PROBLEM -> alertas (severidade do Zabbix).

O nó do inventário é ligado ao host pelo nome técnico (`host`, não o nome visível): vale
`labels.zabbix_host` (configurável) ou, na falta, o próprio nome do nó. A autenticação usa
token de API no cabeçalho `Authorization: Bearer` (Zabbix 6.4+); crie um usuário só leitura.
"""

from __future__ import annotations

import asyncio
import math
import re
import time
from datetime import UTC, datetime
from typing import Any

import httpx

from obsmap.config import ZabbixSettings
from obsmap.datasources.base import Alert, DatasourceError, NodeMetrics, Snapshot
from obsmap.datasources.http import make_client, request_json
from obsmap.inventory import Node

ENDPOINT = "/api_jsonrpc.php"

# Severidade do trigger (0..5) -> nome. "high" e "disaster" contam como crítico no mapa.
SEVERITY = ("not_classified", "information", "warning", "average", "high", "disaster")

# Chaves dos templates "Linux by Zabbix agent" e "Windows by Zabbix agent".
CPU_KEYS = frozenset({"system.cpu.util", "system.cpu.util[]", "system.cpu.util[,,avg1]"})
MEMORY_KEYS = frozenset({"vm.memory.utilization", "vm.memory.util"})
DISK_KEY = re.compile(r"^vfs\.fs\.(dependent\.)?size\[[^\]]*,pused\]$")
# Termos de busca (LIKE) para trazer os candidatos acima numa chamada só.
ITEM_SEARCH = ["system.cpu.util", "vm.memory.util", "pused"]

# Valor de item mais velho que isso é tratado como "sem dado" (agente parado, por exemplo).
MAX_ITEM_AGE_S = 15 * 60

# interface.available / host.active_available: 0 = desconhecido, 1 = ok, 2 = indisponível
AVAILABLE, UNAVAILABLE = "1", "2"


class ZabbixDatasource:
    name = "zabbix"

    def __init__(
        self,
        settings: ZabbixSettings,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if settings.token_file is None:
            raise DatasourceError("token do Zabbix não configurado")
        # O token vai por requisição (não como padrão do cliente): `apiinfo.version` precisa
        # ser chamado sem autenticação.
        self._auth = {"Authorization": f"Bearer {settings.token_file.read_text('utf-8').strip()}"}
        self.settings = settings
        self.label = settings.host_label
        self._client = make_client(
            settings.url,
            {"Accept": "application/json", "Content-Type": "application/json-rpc"},
            settings.timeout_s,
            settings.verify_tls,
            settings.ca_file,
            transport,
        )
        self._id = 0

    async def aclose(self) -> None:
        await self._client.aclose()

    # --- JSON-RPC ------------------------------------------------------------------------

    async def call(self, method: str, params: dict[str, Any] | list[Any], auth: bool = True) -> Any:
        self._id += 1
        body = {"jsonrpc": "2.0", "method": method, "params": params, "id": self._id}
        headers = self._auth if auth else {}
        payload = await request_json(self._client, "POST", ENDPOINT, json=body, headers=headers)
        if not isinstance(payload, dict):
            raise DatasourceError(f"resposta inválida em {method}")
        if "error" in payload:
            err = payload["error"] if isinstance(payload["error"], dict) else {}
            # message/data do Zabbix vão só para o log do servidor (via DatasourceError)
            detail = str(err.get("data") or err.get("message") or "erro")[:200]
            raise DatasourceError(f"{method}: {detail}")
        if "result" not in payload:
            raise DatasourceError(f"resposta sem resultado em {method}")
        return payload["result"]

    async def version(self) -> str:
        """Versão da API (`apiinfo.version`, chamada sem token). Útil para diagnóstico."""
        return str(await self.call("apiinfo.version", [], auth=False))

    def host_name(self, node: Node) -> str:
        return node.labels.get(self.label) or node.name

    # --- chamadas ----------------------------------------------------------------------------

    async def hosts(self, names: list[str]) -> dict[str, dict[str, Any]]:
        """{host técnico: registro}. Hosts desabilitados vêm com status "1"."""
        result = await self.call(
            "host.get",
            {
                "output": ["hostid", "host", "status", "active_available"],
                "filter": {"host": names},
                "selectInterfaces": ["type", "available"],
            },
        )
        if not isinstance(result, list):
            raise DatasourceError("host.get não devolveu uma lista")
        return {str(h.get("host")): h for h in result if isinstance(h, dict)}

    async def items(self, hostids: list[str]) -> dict[str, dict[str, float]]:
        """{hostid: {"cpu"|"memory"|"disk": valor}}; disco = pior sistema de arquivos."""
        result = await self.call(
            "item.get",
            {
                "output": ["hostid", "key_", "lastvalue", "lastclock"],
                "hostids": hostids,
                "search": {"key_": ITEM_SEARCH},
                "searchByAny": True,
                "monitored": True,
            },
        )
        now = time.time()
        out: dict[str, dict[str, float]] = {}
        for item in result if isinstance(result, list) else []:
            key = str(item.get("key_", ""))
            if key in CPU_KEYS:
                kind = "cpu"
            elif key in MEMORY_KEYS:
                kind = "memory"
            elif DISK_KEY.match(key):
                kind = "disk"
            else:
                continue
            try:
                value = float(item["lastvalue"])
                clock = int(item.get("lastclock") or 0)
            except (KeyError, TypeError, ValueError):
                continue
            if clock <= 0 or now - clock > MAX_ITEM_AGE_S or math.isnan(value):
                continue
            host = out.setdefault(str(item.get("hostid")), {})
            host[kind] = max(value, host.get(kind, value))  # vários discos: o pior
        return out

    async def problems(self, hostids: list[str]) -> dict[str, list[Alert]]:
        """Triggers em PROBLEM, monitorados e sem dependência em problema, por hostid."""
        result = await self.call(
            "trigger.get",
            {
                "output": ["triggerid", "description", "priority", "lastchange", "comments"],
                "hostids": hostids,
                "filter": {"value": 1},
                "monitored": True,
                "skipDependent": True,
                "expandDescription": True,
                "selectHosts": ["hostid"],
            },
        )
        out: dict[str, list[Alert]] = {}
        for trig in result if isinstance(result, list) else []:
            try:
                priority = int(trig.get("priority", 0))
                since = int(trig.get("lastchange") or 0)
            except (TypeError, ValueError):
                priority, since = 0, 0
            alert = Alert(
                name=str(trig.get("description", "?"))[:200],
                state="firing",
                severity=SEVERITY[priority] if 0 <= priority < len(SEVERITY) else "none",
                description=str(trig.get("comments") or "")[:1000],
                active_at=datetime.fromtimestamp(since, UTC).isoformat() if since else None,
                source=self.name,
            )
            for h in trig.get("hosts") or []:
                out.setdefault(str(h.get("hostid")), []).append(alert)
        return out

    # --- Datasource --------------------------------------------------------------------------

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        names = sorted({self.host_name(n) for n in nodes})
        hosts = await self.hosts(names)  # sem isto não há como saber o "up": erro total
        monitored = {name: h for name, h in hosts.items() if str(h.get("status")) == "0"}
        hostids = [str(h["hostid"]) for h in monitored.values()]

        errors: list[str] = []
        items: dict[str, dict[str, float]] = {}
        problems: dict[str, list[Alert]] = {}
        if hostids:
            items_r, problems_r = await asyncio.gather(
                self.items(hostids), self.problems(hostids), return_exceptions=True
            )
            if isinstance(items_r, BaseException):
                errors.append(f"métricas: {items_r}")
            else:
                items = items_r
            if isinstance(problems_r, BaseException):
                errors.append(f"alertas: {problems_r}")
            else:
                problems = problems_r

        metrics: dict[str, NodeMetrics] = {}
        for node in nodes:
            host = monitored.get(self.host_name(node))
            if host is None:  # não existe no Zabbix ou está desabilitado
                metrics[node.name] = NodeMetrics()
                continue
            hid = str(host["hostid"])
            values = items.get(hid, {})
            metrics[node.name] = NodeMetrics(
                up=_availability(host),
                cpu_pct=_round(values.get("cpu")),
                memory_pct=_round(values.get("memory")),
                disk_pct=_round(values.get("disk")),
                alerts=problems.get(hid, []),
            )
        return Snapshot(metrics, errors)


def _availability(host: dict[str, Any]) -> bool | None:
    """Alguma interface disponível = no ar; todas indisponíveis = fora; senão, sem dado."""
    states = {str(i.get("available")) for i in host.get("interfaces") or []}
    active = str(host.get("active_available", "0"))  # agente ativo (Zabbix 6.2+)
    if AVAILABLE in states or active == AVAILABLE:
        return True
    if UNAVAILABLE in states or active == UNAVAILABLE:
        return False
    return None


def _round(value: float | None) -> float | None:
    return None if value is None else round(value, 1)
