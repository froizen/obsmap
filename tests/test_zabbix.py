from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from obsmap.config import ConfigError, PrometheusSettings, Settings, ZabbixSettings
from obsmap.datasources import build_datasource
from obsmap.datasources.base import DatasourceError
from obsmap.datasources.zabbix import ZabbixDatasource
from obsmap.inventory import Node

NOW = int(time.time())


def _node(name: str, zabbix_host: str | None = None, os: str = "linux") -> Node:
    labels = {"zabbix_host": zabbix_host} if zabbix_host else {}
    return Node(name=name, group="g", os=os, address="x", credential="c", labels=labels)  # type: ignore[arg-type]


NODES = [
    _node("web-01", "srv-web-01"),
    _node("web-02", "srv-web-02"),
    _node("db-01"),  # sem label: usa o nome do nó
    _node("desligado", "srv-off"),
    _node("fantasma", "nao-existe-no-zabbix"),
]

HOSTS = [
    # agente passivo disponível
    {"hostid": "101", "host": "srv-web-01", "status": "0", "active_available": "0",
     "interfaces": [{"type": "1", "available": "1"}]},
    # agente indisponível
    {"hostid": "102", "host": "srv-web-02", "status": "0", "active_available": "0",
     "interfaces": [{"type": "1", "available": "2"}]},
    # só agente ativo, disponível
    {"hostid": "103", "host": "db-01", "status": "0", "active_available": "1", "interfaces": []},
    # host desabilitado no Zabbix
    {"hostid": "104", "host": "srv-off", "status": "1", "active_available": "0",
     "interfaces": [{"type": "1", "available": "1"}]},
]  # fmt: skip

ITEMS = [
    {"hostid": "101", "key_": "system.cpu.util", "lastvalue": "23.456", "lastclock": str(NOW)},
    {"hostid": "101", "key_": "vm.memory.utilization", "lastvalue": "41", "lastclock": str(NOW)},
    {"hostid": "101", "key_": "vfs.fs.dependent.size[/,pused]", "lastvalue": "37",
     "lastclock": str(NOW)},
    {"hostid": "101", "key_": "vfs.fs.dependent.size[/var,pused]", "lastvalue": "93.2",
     "lastclock": str(NOW)},
    # chave parecida, mas não é a de uso total de CPU: ignorada
    {"hostid": "101", "key_": "system.cpu.util[,iowait]", "lastvalue": "99", "lastclock": str(NOW)},
    # valor velho (agente parado há horas): vira "sem dado"
    {"hostid": "103", "key_": "system.cpu.util", "lastvalue": "50", "lastclock": str(NOW - 7200)},
    {"hostid": "103", "key_": "vm.memory.util", "lastvalue": "66", "lastclock": str(NOW)},
]  # fmt: skip

TRIGGERS = [
    {"triggerid": "9001", "description": "Zabbix agent is not available (for 3m)",
     "priority": "4", "lastchange": str(NOW - 120), "comments": "agente fora",
     "hosts": [{"hostid": "102"}]},
    {"triggerid": "9002", "description": "High CPU utilization (over 90% for 5m)",
     "priority": "2", "lastchange": str(NOW - 60), "comments": "", "hosts": [{"hostid": "101"}]},
]  # fmt: skip


def _transport(
    overrides: dict[str, Any] | None = None, seen: list[dict[str, Any]] | None = None
) -> httpx.MockTransport:
    results: dict[str, Any] = {"host.get": HOSTS, "item.get": ITEMS, "trigger.get": TRIGGERS}
    results.update(overrides or {})

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/zabbix/api_jsonrpc.php"
        body = json.loads(request.content)
        if seen is not None:
            seen.append({"body": body, "headers": dict(request.headers)})
        result = results[body["method"]]
        if isinstance(result, httpx.Response):
            return result
        if isinstance(result, dict) and "error" in result:
            return httpx.Response(200, json={"jsonrpc": "2.0", **result, "id": body["id"]})
        return httpx.Response(200, json={"jsonrpc": "2.0", "result": result, "id": body["id"]})

    return httpx.MockTransport(handler)


def _ds(transport: httpx.MockTransport, tmp_path: Path, **kw: Any) -> ZabbixDatasource:
    token = tmp_path / "token"
    token.write_text("segredo-do-token\n", encoding="utf-8")
    settings = ZabbixSettings(url="https://zbx.exemplo/zabbix", token_file=token, **kw)
    return ZabbixDatasource(settings, transport=transport)


async def test_mapeia_disponibilidade_metricas_e_problemas(tmp_path: Path) -> None:
    ds = _ds(_transport(), tmp_path)
    snap = await ds.fetch(NODES)
    await ds.aclose()
    assert snap.partial_errors == []
    web1, web2, db1 = snap.metrics["web-01"], snap.metrics["web-02"], snap.metrics["db-01"]
    assert web1.up is True and web1.cpu_pct == 23.5 and web1.memory_pct == 41.0
    assert web1.disk_pct == 93.2  # pior sistema de arquivos
    assert [a.name for a in web1.alerts] == ["High CPU utilization (over 90% for 5m)"]
    assert web1.alerts[0].severity == "warning"
    assert web2.up is False
    assert web2.alerts[0].severity == "high" and web2.alerts[0].state == "firing"
    assert web2.alerts[0].active_at is not None
    assert db1.up is True  # agente ativo
    assert db1.cpu_pct is None  # valor velho descartado
    assert db1.memory_pct == 66.0
    # desabilitado no Zabbix ou inexistente: sem dados (cinza), nunca verde
    assert snap.metrics["desligado"].up is None
    assert snap.metrics["fantasma"].up is None


async def test_token_no_cabecalho_e_parametros_fixos(tmp_path: Path) -> None:
    seen: list[dict[str, Any]] = []
    ds = _ds(_transport(seen=seen), tmp_path)
    await ds.fetch(NODES)
    await ds.aclose()
    methods = [s["body"]["method"] for s in seen]
    assert methods[0] == "host.get" and sorted(methods[1:]) == ["item.get", "trigger.get"]
    for s in seen:
        assert s["headers"]["authorization"] == "Bearer segredo-do-token"
        assert "auth" not in s["body"]  # token nunca no corpo
    host_get = seen[0]["body"]["params"]
    assert host_get["filter"]["host"] == sorted(
        ["srv-web-01", "srv-web-02", "db-01", "srv-off", "nao-existe-no-zabbix"]
    )
    # métricas e alertas só dos hosts monitorados (o desabilitado fica de fora)
    item_get = next(s["body"]["params"] for s in seen if s["body"]["method"] == "item.get")
    assert sorted(item_get["hostids"]) == ["101", "102", "103"]


async def test_falha_no_host_get_derruba_a_consulta(tmp_path: Path) -> None:
    err = {"error": {"code": -32602, "message": "Invalid params.", "data": "Not authorized."}}
    ds = _ds(_transport({"host.get": err}), tmp_path)
    with pytest.raises(DatasourceError, match="Not authorized"):
        await ds.fetch(NODES)
    await ds.aclose()


async def test_falha_em_metricas_ou_alertas_e_parcial(tmp_path: Path) -> None:
    ds = _ds(_transport({"item.get": httpx.Response(500)}), tmp_path)
    snap = await ds.fetch(NODES)
    await ds.aclose()
    assert snap.metrics["web-01"].up is True and snap.metrics["web-01"].cpu_pct is None
    assert snap.metrics["web-02"].alerts  # alertas vieram
    assert len(snap.partial_errors) == 1 and "métricas" in snap.partial_errors[0]


async def test_respostas_invalidas(tmp_path: Path) -> None:
    for bad in (httpx.Response(200, content=b"nao e json"), httpx.Response(302)):
        ds = _ds(_transport({"host.get": bad}), tmp_path)
        with pytest.raises(DatasourceError):
            await ds.fetch(NODES)
        await ds.aclose()


async def test_label_de_host_configuravel(tmp_path: Path) -> None:
    node = Node(name="web-01", group="g", os="linux", address="x", credential="c",
                labels={"zbx": "srv-web-01"})  # fmt: skip
    ds = _ds(_transport(), tmp_path, host_label="zbx")
    snap = await ds.fetch([node])
    await ds.aclose()
    assert snap.metrics["web-01"].up is True


def test_build_datasource_escolhe_zabbix(tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text("t", encoding="utf-8")
    settings = Settings(
        data_dir=tmp_path,
        inventory_path=tmp_path / "i.yaml",
        actions_path=tmp_path / "a.yaml",
        credentials_path=tmp_path / "c.yaml",
        zabbix=ZabbixSettings(url="https://zbx.exemplo", token_file=token),
    )
    settings.validate()
    ds = build_datasource(settings)
    assert ds is not None and ds.name == "zabbix"


@pytest.mark.parametrize(
    "kw",
    [
        {"url": "ftp://zbx"},
        {"url": "https://user:senha@zbx.exemplo"},
        {"url": "https://zbx.exemplo", "token_file": None},  # token obrigatório
        {"url": "http://zbx.exemplo"},  # token por http fora de localhost
        {"url": "https://zbx.exemplo", "timeout_s": 0},
    ],
)
def test_configuracao_invalida(kw: dict[str, Any]) -> None:
    base: dict[str, Any] = {"token_file": Path("/run/secrets/zbx")}
    base.update(kw)
    with pytest.raises(ConfigError):
        ZabbixSettings(**base).validate()


def test_http_local_aceito_para_desenvolvimento() -> None:
    ZabbixSettings(url="http://127.0.0.1:9098", token_file=Path("t")).validate()


def test_as_duas_fontes_juntas_viram_composta(tmp_path: Path) -> None:
    token = tmp_path / "t"
    token.write_text("t", encoding="utf-8")
    settings = Settings(
        data_dir=tmp_path,
        inventory_path=tmp_path / "i.yaml",
        actions_path=tmp_path / "a.yaml",
        credentials_path=tmp_path / "c.yaml",
        prometheus=PrometheusSettings(url="http://127.0.0.1:9090"),
        zabbix=ZabbixSettings(url="http://127.0.0.1:9098", token_file=token),
    )
    settings.validate()
    ds = build_datasource(settings)
    assert ds is not None and ds.name == "prometheus+zabbix"


async def test_token_nao_vai_no_apiinfo_version(tmp_path: Path) -> None:
    seen: list[dict[str, Any]] = []
    ds = _ds(_transport({"apiinfo.version": "8.0.1"}, seen=seen), tmp_path)
    assert await ds.version() == "8.0.1"
    await ds.aclose()
    assert "authorization" not in seen[0]["headers"]
