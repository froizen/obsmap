"""Estou vendo e janela de manutenção: regras, permissões, auditoria e visão de saúde."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pyotp
import pytest
from fastapi.testclient import TestClient

from obsmap.config import Settings
from obsmap.datasources.base import NodeMetrics
from obsmap.db import Database
from obsmap.health import NodeHealth
from obsmap.marks import MarkError, MarkStore
from obsmap.security.users import Role, UserStore
from obsmap.web.app import build_state, create_app, tidy_marks
from obsmap.web.state import AppState

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"
NOW = 1_800_000_000.0


@pytest.fixture
def marks(db: Database) -> MarkStore:
    UserStore(db).create("ana", SENHA, Role.OPERATOR)
    return MarkStore(db)


# --- regras ------------------------------------------------------------------------------


def test_estou_vendo_uma_pessoa_por_no(marks: MarkStore) -> None:
    marks.ack("web-01", 1, "ana", "  olhando   o nginx \n", now=NOW)
    assert marks.acks()["web-01"].note == "olhando o nginx"  # sem quebra de linha
    marks.ack("web-01", 1, "bia", "assumi", now=NOW + 5)  # quem marca de novo assume
    assert marks.acks()["web-01"].username == "bia"
    assert marks.release("web-01") is not None
    assert marks.release("web-01") is None
    with pytest.raises(MarkError):
        marks.ack("web-01", 1, "ana", "x" * 201)


def test_manutencao_tem_motivo_e_fim(marks: MarkStore) -> None:
    with pytest.raises(MarkError, match="motivo"):
        marks.start_maintenance("db-01", 1, "ana", "   ", 60, now=NOW)
    for minutes in (4, 168 * 60 + 1):
        with pytest.raises(MarkError, match="duração"):
            marks.start_maintenance("db-01", 1, "ana", "patch", minutes, now=NOW)
    m = marks.start_maintenance("db-01", 1, "ana", "patch do kernel", 30, now=NOW)
    assert m.until == NOW + 1800
    assert "db-01" in marks.maintenance(now=NOW + 1799)
    assert marks.maintenance(now=NOW + 1800) == {}  # venceu: some sozinha
    assert [x.node for x in marks.purge(now=NOW + 1800)] == ["db-01"]
    assert marks.purge(now=NOW + 1800) == []


def test_decora_a_visao_de_saude(marks: MarkStore) -> None:
    marks.ack("web-01", 1, "ana", "vendo", now=NOW)
    marks.start_maintenance("db-01", 1, "ana", "patch", 60, now=NOW)
    view: dict[str, Any] = {"nodes": {"web-01": {}, "db-01": {}, "app-01": {}}}
    marks.decorate(view, now=NOW + 10)
    assert view["nodes"]["web-01"]["ack"] == {"by": "ana", "note": "vendo", "since": NOW}
    assert view["nodes"]["db-01"]["maintenance"]["until"] == NOW + 3600
    assert view["nodes"]["app-01"] == {"ack": None, "maintenance": None}


class _Health:
    def __init__(self, statuses: dict[str, str], stale: bool = False) -> None:
        self.statuses, self.stale = statuses, stale

    def is_stale(self) -> bool:
        return self.stale

    def node(self, name: str) -> NodeHealth:
        return NodeHealth(self.statuses[name], [], NodeMetrics())  # type: ignore[arg-type]


class _Audit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def append(self, event: str, actor: str | None, data: dict[str, Any]) -> None:
        self.events.append((event, data))


def test_estou_vendo_some_quando_o_no_volta(marks: MarkStore) -> None:
    marks.ack("web-01", 1, "ana")
    marks.ack("web-02", 1, "ana")
    audit = _Audit()
    tidy_marks(marks, _Health({"web-01": "ok", "web-02": "down"}, stale=True), audit)  # type: ignore[arg-type]
    assert set(marks.acks()) == {"web-01", "web-02"}  # dado velho: não conclui nada
    tidy_marks(marks, _Health({"web-01": "ok", "web-02": "down"}), audit)  # type: ignore[arg-type]
    assert set(marks.acks()) == {"web-02"}
    assert audit.events == [("node.ack_released", {"node": "web-01", "by": "ana", "auto": True})]


def test_manutencao_vencida_encerra_e_audita(marks: MarkStore) -> None:
    marks.start_maintenance("db-01", 1, "ana", "patch", 5, now=0)
    audit = _Audit()
    tidy_marks(marks, _Health({}), audit)  # type: ignore[arg-type]
    assert audit.events == [("node.maintenance_ended", {"node": "db-01", "auto": True})]


# --- API ---------------------------------------------------------------------------------


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nada.yaml",
    )
    st = build_state(settings)
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        yield c


def _login(client: TestClient, state: AppState, name: str, role: Role, **kw: Any) -> str:
    user = state.users.create(name, SENHA, role, **kw)
    if role.requires_mfa:
        secret = pyotp.random_base32()
        state.users.set_pending_totp(user.id, secret)
        state.users.enable_totp(user.id, 0)
    r = client.post("/api/auth/login", json={"username": name, "password": SENHA})
    csrf: str = r.json()["csrf"]
    if role.requires_mfa:
        r = client.post(
            "/api/auth/totp",
            json={"code": pyotp.TOTP(secret).now()},
            headers={"X-CSRF-Token": csrf},
        )
        csrf = r.json()["csrf"]
    return csrf


def _events(state: AppState) -> list[dict[str, Any]]:
    lines = state.settings.audit_path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def test_operador_marca_e_libera(client: TestClient, state: AppState) -> None:
    h = {"X-CSRF-Token": _login(client, state, "ana", Role.OPERATOR, groups=["web"])}
    before = state.hub.snapshot()["health"]
    r = client.post("/api/nodes/web-01/ack", json={"note": "olhando"}, headers=h)
    assert r.status_code == 200 and r.json()["by"] == "ana"
    assert state.hub.snapshot()["health"] > before  # a TV recebe na hora
    node = client.get("/api/health").json()["nodes"]["web-01"]
    assert node["ack"]["by"] == "ana" and node["maintenance"] is None

    r = client.post(
        "/api/nodes/web-01/maintenance", json={"reason": "troca de disco", "minutes": 60}, headers=h
    )
    assert r.status_code == 200
    assert client.get("/api/health").json()["nodes"]["web-01"]["maintenance"]["by"] == "ana"
    assert client.delete("/api/nodes/web-01/maintenance", headers=h).json() == {"ended": True}
    assert client.delete("/api/nodes/web-01/ack", headers=h).json() == {"released": True}
    events = [e["event"] for e in _events(state) if e["event"].startswith("node.")]
    assert events == [
        "node.ack",
        "node.maintenance_started",
        "node.maintenance_ended",
        "node.ack_released",
    ]


def test_fora_do_grupo_ou_inexistente_e_404(client: TestClient, state: AppState) -> None:
    h = {"X-CSRF-Token": _login(client, state, "ana", Role.OPERATOR, groups=["web"])}
    for name in ("db-01", "nao-existe", "192.0.2.11"):
        assert client.post(f"/api/nodes/{name}/ack", json={}, headers=h).status_code == 404
    body = {"reason": "x", "minutes": 60}
    assert client.post("/api/nodes/db-01/maintenance", json=body, headers=h).status_code == 404


@pytest.mark.parametrize("role", [Role.READER, Role.DISPLAY])
def test_leitor_e_tela_nao_marcam(client: TestClient, state: AppState, role: Role) -> None:
    h = {"X-CSRF-Token": _login(client, state, "leo", role, groups=["*"])}
    assert client.post("/api/nodes/web-01/ack", json={}, headers=h).status_code == 403
    body = {"reason": "x", "minutes": 60}
    assert client.post("/api/nodes/web-01/maintenance", json=body, headers=h).status_code == 403


@pytest.mark.parametrize(
    "body",
    [
        {"reason": "", "minutes": 60},
        {"reason": "x", "minutes": 1},
        {"reason": "x", "minutes": 100_000},
        {"reason": "x" * 201, "minutes": 60},
        {"reason": "x", "minutes": 60, "extra": 1},
    ],
)
def test_manutencao_invalida(client: TestClient, state: AppState, body: dict[str, Any]) -> None:
    h = {"X-CSRF-Token": _login(client, state, "ana", Role.OPERATOR, groups=["*"])}
    assert client.post("/api/nodes/web-01/maintenance", json=body, headers=h).status_code == 422


def test_sem_csrf_recusado(client: TestClient, state: AppState) -> None:
    _login(client, state, "ana", Role.OPERATOR, groups=["*"])
    assert client.post("/api/nodes/web-01/ack", json={}).status_code == 403
