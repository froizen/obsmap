"""Modo só leitura (piloto): nada que execute é carregado, e o servidor recusa execução."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pyotp
import pytest
from fastapi.testclient import TestClient

from obsmap.cli import main
from obsmap.config import Settings
from obsmap.executor.manager import ExecError
from obsmap.inventory import Inventory
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"


def _settings(tmp_path: Path, **kw: Any) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
        **kw,
    )


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    # runbooks e credenciais apontam para arquivos que nem existem: não podem ser lidos
    settings = replace(
        _settings(tmp_path, read_only=True),
        actions_path=tmp_path / "nao-existe-actions.yaml",
    )
    st = build_state(settings)
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        yield c


def _admin(client: TestClient, state: AppState) -> dict[str, str]:
    user = state.users.create("chefe", SENHA, Role.ADMIN, groups=["*"], actions=["*"])
    secret = pyotp.random_base32()
    state.users.set_pending_totp(user.id, secret)
    state.users.enable_totp(user.id, 0)
    r = client.post("/api/auth/login", json={"username": "chefe", "password": SENHA})
    assert r.json()["read_only"] is True
    r = client.post(
        "/api/auth/totp",
        json={"code": pyotp.TOTP(secret).now()},
        headers={"X-CSRF-Token": r.json()["csrf"]},
    )
    return {"X-CSRF-Token": r.json()["csrf"]}


def test_nada_que_execute_e_carregado(state: AppState) -> None:
    assert state.catalog.actions == []
    assert state.credentials.credentials == {}
    assert state.manager.runners == {}  # sem SSH nem WinRM


def test_execucao_recusada_mesmo_pela_api(client: TestClient, state: AppState) -> None:
    h = _admin(client, state)
    assert client.get("/api/auth/me").json()["read_only"] is True
    assert client.get("/api/actions").json() == []
    body = {"action": "restart-service", "targets": ["web-01"]}
    r = client.post("/api/runs", json=body, headers=h)
    assert r.status_code == 403 and "só leitura" in r.json()["detail"]
    # o mapa e as marcações continuam funcionando
    assert client.get("/api/inventory").status_code == 200
    assert client.get("/api/health").status_code == 200
    assert client.post("/api/nodes/web-01/ack", json={}, headers=h).status_code == 200


def test_aprovacao_pendente_de_antes_nao_roda(state: AppState) -> None:
    approver = state.users.create("bia", SENHA, Role.ADMIN, groups=["*"], actions=["*"])
    with pytest.raises(ExecError) as exc:
        state.manager.approve(approver, "qualquer")
    assert exc.value.status == 403


def test_inicio_auditado_com_o_modo(client: TestClient, state: AppState) -> None:
    lines = state.settings.audit_path.read_text(encoding="utf-8").splitlines()
    started = [json.loads(x) for x in lines if '"app.started"' in x]
    assert started[-1]["data"]["read_only"] is True


def test_no_sem_credencial_e_valido() -> None:
    inv = Inventory.model_validate(
        {"groups": {"g": {}}, "nodes": [{"name": "a", "group": "g", "os": "linux", "address": "h"}]}
    )
    assert inv.nodes[0].credential is None


def test_check_config_nao_le_runbooks_nem_credenciais(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OBSMAP_INVENTORY", str(EXAMPLES / "inventory.yaml"))
    monkeypatch.setenv("OBSMAP_ACTIONS", str(tmp_path / "nao-existe.yaml"))
    monkeypatch.setenv("OBSMAP_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("OBSMAP_READ_ONLY", "true")
    assert main(["check-config"]) == 0
    assert "modo só leitura" in capsys.readouterr().out
