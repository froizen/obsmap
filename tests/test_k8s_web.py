"""Kubernetes no painel: visão por grupo, detalhe do workload e o que nunca vaza."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from obsmap.config import Settings
from obsmap.datasources.base import Snapshot
from obsmap.inventory import Node
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState
from test_kubernetes import _source

SENHA = "senha-bem-comprida-1"
INVENTORY = """\
groups: {web: {}, pag: {}}
clusters:
  - name: k8s-demo
    description: Cluster de exemplo
    selector: {cluster: demo}
    namespaces: {loja: web, pagamentos: pag}
"""


class NoNodes:
    name = "prometheus"

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        return Snapshot({})

    async def aclose(self) -> None:
        pass


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    inv = tmp_path / "inventory.yaml"
    inv.write_text(INVENTORY, encoding="utf-8")
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=inv,
        actions_path=tmp_path / "nao-usado.yaml",
        credentials_path=tmp_path / "nao-usado.yaml",
        read_only=True,
    )
    kube, _ = _source()
    st = build_state(settings, datasource=NoNodes(), kube=kube)
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        c.portal.call(state.health.refresh)  # type: ignore[union-attr]
        yield c


def _login(client: TestClient, state: AppState, groups: list[str]) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=groups)
    r = client.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
    assert r.status_code == 200


def test_leitor_ve_so_os_workloads_do_seu_grupo(client: TestClient, state: AppState) -> None:
    _login(client, state, ["web"])
    clusters = client.get("/api/health").json()["clusters"]
    assert [c["name"] for c in clusters] == ["k8s-demo"]
    ws = {w["id"]: w for w in clusters[0]["workloads"]}
    assert set(ws) == {
        "k8s-demo/loja/deployment/checkout",
        "k8s-demo/loja/deployment/vitrine",
        "k8s-demo/loja/statefulset/redis",
    }  # pagamentos é do grupo pag
    checkout = ws["k8s-demo/loja/deployment/checkout"]
    assert checkout["status"] == "warning" and (checkout["desired"], checkout["available"]) == (
        3,
        2,
    )
    assert "pods" not in checkout  # detalhe só sob demanda, o stream fica leve
    assert clusters[0]["error"] is None and not clusters[0]["stale"]


def test_cluster_sem_namespace_visivel_some(client: TestClient, state: AppState) -> None:
    state.inventory = state.inventory.model_copy(
        update={"groups": {**state.inventory.groups, "outro": state.inventory.groups["web"]}}
    )
    _login(client, state, ["outro"])
    assert client.get("/api/health").json()["clusters"] == []


def test_detalhe_do_workload(client: TestClient, state: AppState) -> None:
    _login(client, state, ["web"])
    r = client.get("/api/k8s/k8s-demo/loja/deployment/checkout")
    assert r.status_code == 200
    body = r.json()
    assert body["pod_count"] == 3 and body["pods"][0]["name"] == "checkout-7d9-b"
    app = next(c for c in body["pods"][0]["containers"] if c["name"] == "app")
    assert app["waiting_reason"] == "CrashLoopBackOff" and app["restarts_recent"] == 4


@pytest.mark.parametrize(
    "path",
    [
        "/api/k8s/k8s-demo/pagamentos/deployment/api",  # existe, mas é de outro grupo
        "/api/k8s/k8s-demo/loja/deployment/nao-existe",
        "/api/k8s/outro/loja/deployment/checkout",
        "/api/k8s/k8s-demo/kube-system/deployment/coredns",  # fora da allowlist
    ],
)
def test_detalhe_404_nao_revela_se_existe(client: TestClient, state: AppState, path: str) -> None:
    _login(client, state, ["web"])
    assert client.get(path).status_code == 404


def test_detalhe_recusa_nome_invalido(client: TestClient, state: AppState) -> None:
    _login(client, state, ["web"])
    assert client.get("/api/k8s/k8s-demo/loja/deployment/Checkout").status_code == 422
    assert client.get("/api/k8s/k8s-demo/loja/deployment/a%20b").status_code == 422


def test_tela_nao_abre_detalhe(client: TestClient, state: AppState) -> None:
    state.users.create("tv", SENHA, Role.DISPLAY, groups=["web"])
    client.post("/api/auth/login", json={"username": "tv", "password": SENHA})
    assert len(client.get("/api/health").json()["clusters"][0]["workloads"]) == 3
    assert client.get("/api/k8s/k8s-demo/loja/deployment/checkout").status_code == 403


def test_dados_velhos_viram_desconhecido(client: TestClient, state: AppState) -> None:
    _login(client, state, ["web"])
    state.health._state.clusters_at = time.time() - 3600
    clusters = client.get("/api/health").json()["clusters"]
    assert clusters[0]["stale"]
    assert {w["status"] for w in clusters[0]["workloads"]} == {"unknown"}
    detail = client.get("/api/k8s/k8s-demo/loja/deployment/checkout").json()
    assert detail["status"] == "unknown"


def test_executor_e_verificacao_enxergam_o_workload(client: TestClient, state: AppState) -> None:
    wid = "k8s-demo/loja/deployment/checkout"
    health = state.health
    assert state.manager.workloads is not None
    w = state.manager.workloads(wid)
    assert w is not None and w.id == wid
    assert state.manager.workloads("k8s-demo/loja/deployment/nao-existe") is None
    status = health.workload(wid)[1]
    assert health.status_of(wid) == status
    assert health.status_of("k8s-demo/loja/deployment/nao-existe") == "unknown"
    outcome = client.portal.call(health.wait_for, [wid], frozenset({status}), 5)  # type: ignore[union-attr]
    assert outcome == (True, {wid: status})
