"""Alvos do Prometheus fora do inventário (só admin, só leitura)."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from obsmap import discovery as disc
from obsmap.config import PrometheusSettings, Settings
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.discovery import DiscoveryError, DiscoveryService
from obsmap.inventory import Inventory
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState
from test_web import BASE, SENHA, _login, _mfa_user

INVENTORY = Inventory.model_validate(
    {
        "groups": {"web": {}},
        "nodes": [
            {
                "name": "web-01",
                "group": "web",
                "os": "linux",
                "address": "web-01.exemplo.interno",
                "labels": {"instance": "web-01:9100"},
            }
        ],
    }
)


def _series(instance: str | None, job: str, up: int) -> dict[str, Any]:
    metric = {"__name__": "up", "job": job}
    if instance is not None:
        metric["instance"] = instance
    return {"metric": metric, "value": [0, str(up)]}


UP = [
    _series("web-01:9100", "node", 1),  # gerenciado: não aparece
    _series("novo-01:9100", "node", 0),  # fora do ar, com alerta
    _series("novo-02:9100", "node", 1),
    _series("novo-02:9100", "blackbox", 1),  # mesmo alvo em outro job: aparece uma vez
    _series("a" * 300, "node", 1),  # instância gigante: ignorada
    _series(None, "pushgateway", 1),  # sem instância: ignorada
]
ALERTS = [
    {
        "labels": {"alertname": "InstanceDown", "instance": "novo-01:9100", "severity": "critical"},
        "annotations": {},
        "state": "firing",
        "activeAt": "2026-12-08T10:00:00Z",
    }
]


class FakeProm:
    def __init__(self) -> None:
        self.up = UP
        self.fail_up = False
        self.fail_alerts = False
        self.queries = 0

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/alerts":
            if self.fail_alerts:
                return httpx.Response(500)
            return httpx.Response(200, json={"status": "success", "data": {"alerts": ALERTS}})
        query = request.url.params["query"]
        if query != "up":  # consultas extras do trecho de YAML (distro, nodename, windows)
            extra = {
                "node_os_info": [{"metric": {"instance": "novo-01:9100", "id": "debian"}}],
                "node_uname_info": [{"metric": {"instance": "novo-02:9100", "nodename": "web-01"}}],
            }
            data = {"resultType": "vector", "result": extra.get(query, [])}
            return httpx.Response(200, json={"status": "success", "data": data})
        self.queries += 1
        if self.fail_up:
            return httpx.Response(500)
        data = {"resultType": "vector", "result": self.up}
        return httpx.Response(200, json={"status": "success", "data": data})

    def service(self, inventory: Inventory = INVENTORY, ttl_s: float = 60) -> DiscoveryService:
        prom = PrometheusDatasource(
            PrometheusSettings(url="http://prom.interno:9090"),
            transport=httpx.MockTransport(self.handler),
        )
        return DiscoveryService(prom, inventory, ttl_s=ttl_s)


async def test_so_o_que_o_inventario_nao_lista() -> None:
    fake = FakeProm()
    result = await fake.service().current(now=1000)
    assert [d.instance for d in result.items] == ["novo-01:9100", "novo-02:9100"]
    first = result.items[0]
    assert first.up is False and first.alerts == 1 and first.job == "node"  # problema primeiro
    assert result.items[1].job == "blackbox"  # primeiro job em ordem alfabética
    assert result.total == 2 and not result.truncated and result.at == 1000


async def test_cache_e_erro_mantem_ultima_leitura() -> None:
    fake = FakeProm()
    svc = fake.service(ttl_s=60)
    await svc.current(now=1000)
    await svc.current(now=1030)
    assert fake.queries == 1  # dentro do TTL: sem consulta nova
    fake.fail_up = True
    result = await svc.current(now=1061)
    assert fake.queries == 2
    assert result.error and len(result.items) == 2 and result.at == 1000
    assert result.to_dict()["error"] == "Prometheus indisponível"  # sem detalhe
    await svc.current(now=1070)
    assert fake.queries == 2  # erro também respeita o TTL: não martela o Prometheus


async def test_alertas_fora_do_ar_viram_parcial() -> None:
    fake = FakeProm()
    fake.fail_alerts = True
    result = await fake.service().current(now=0)
    assert result.partial and len(result.items) == 2 and result.items[0].alerts == 0


async def test_teto_de_descobertos(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(disc, "MAX_DISCOVERED", 1)
    result = await FakeProm().service().current(now=0)
    assert len(result.items) == 1 and result.total == 2 and result.truncated


async def test_trecho_de_yaml_para_promover() -> None:
    fake = FakeProm()
    svc = fake.service()
    await svc.current(now=0)
    out = await svc.snippet(["novo-01:9100", "novo-02:9100"])
    data = yaml.safe_load(out["yaml"])
    assert out["yaml"].startswith("# Gerado pelo painel")
    assert "credential:" not in out["yaml"]
    nodes = {n["labels"]["instance"]: n for n in data["nodes"]}
    assert nodes["novo-01:9100"]["name"] == "novo-01"
    assert nodes["novo-01:9100"]["distro"] == "debian"
    # nodename web-01 já existe no inventário: o trecho não colide
    assert nodes["novo-02:9100"]["name"] == "web-01-2"
    assert set(data["groups"]) == {"blackbox", "node"}  # grupos novos (web já existe)
    assert out["missing"] == []
    # colado no inventário atual, continua válido
    Inventory.model_validate(
        {
            "groups": {"web": {}, **data["groups"]},
            "nodes": [n.model_dump() for n in INVENTORY.nodes] + data["nodes"],
        }
    )


@pytest.mark.parametrize(
    "instances, status",
    [
        ([], 400),
        (["novo-01:9100", "novo-01:9100"], 400),
        (["web-01:9100"], 404),  # gerenciado: não está nos descobertos
        (["10.0.0.9:22"], 404),  # qualquer coisa fora da última leitura
    ],
)
async def test_trecho_so_da_ultima_leitura(instances: list[str], status: int) -> None:
    svc = FakeProm().service()
    await svc.current(now=0)
    with pytest.raises(DiscoveryError) as exc:
        await svc.snippet(instances)
    assert exc.value.status == status


async def test_trecho_sem_leitura_previa_recusa() -> None:
    with pytest.raises(DiscoveryError):
        await FakeProm().service().snippet(["novo-01:9100"])


# --- rota -------------------------------------------------------------------------------


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        "groups: {web: {}}\nnodes:\n"
        "  - {name: web-01, group: web, os: linux, address: h1,"
        " labels: {instance: 'web-01:9100'}}\n",
        encoding="utf-8",
    )
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=inv,
        actions_path=tmp_path / "nao-usado.yaml",
        credentials_path=tmp_path / "nao-usado.yaml",
        read_only=True,
    )
    st = build_state(settings, discovery=FakeProm().service())
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url=BASE) as c:
        yield c


def test_so_admin_ve_os_descobertos(client: TestClient, state: AppState) -> None:
    otp = _mfa_user(state, "adm", Role.ADMIN, groups=["*"], actions=["*"])
    op = _mfa_user(state, "op", Role.OPERATOR, groups=["*"], actions=["*"])
    state.users.create("leitor", SENHA, Role.READER, groups=["*"])

    _login(client, "leitor")
    assert client.get("/api/discovered").status_code == 403
    csrf = _login(client, "op", op)
    assert client.get("/api/discovered").status_code == 403
    r = client.post(
        "/api/discovered/snippet",
        json={"instances": ["novo-01:9100"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 403
    csrf = _login(client, "adm", otp)
    body = client.get("/api/discovered").json()
    assert body["enabled"] is True
    assert [d["instance"] for d in body["items"]] == ["novo-01:9100", "novo-02:9100"]
    r = client.post(
        "/api/discovered/snippet",
        json={"instances": ["novo-01:9100"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200 and r.json()["nodes"] == ["novo-01"]
    r = client.post(
        "/api/discovered/snippet",
        json={"instances": ["10.0.0.9:22"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 404
    # descoberto não vira nó: o inventário (a allowlist) continua o mesmo
    assert [n["name"] for n in client.get("/api/inventory").json()["nodes"]] == ["web-01"]


def test_descoberta_desligada(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=Path(__file__).parent.parent / "examples/inventory.yaml",
        actions_path=tmp_path / "x.yaml",
        credentials_path=tmp_path / "x.yaml",
        read_only=True,
        prometheus=PrometheusSettings(url="http://prom.interno:9090"),
        discovery=False,
    )
    st = build_state(settings)
    try:
        assert st.discovery is None
    finally:
        st.db.close()
    settings = Settings(**{**settings.__dict__, "discovery": True})
    st = build_state(settings)
    try:
        assert st.discovery is not None
    finally:
        st.db.close()
