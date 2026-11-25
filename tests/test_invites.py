"""Convites de uso único: senha e MFA definidos pela própria pessoa, nunca pelo admin."""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pyotp
import pytest
from fastapi.testclient import TestClient

from obsmap import cli
from obsmap.config import Settings
from obsmap.db import Database
from obsmap.security.invites import InviteStore
from obsmap.security.users import Role, UserStore
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"
NOVA = "outra-senha-comprida-2"
BASE = "https://testserver"


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
        public_url="https://obsmap.exemplo",
    )
    st = build_state(settings)
    yield st
    st.db.close()


def _admin(client: TestClient, state: AppState) -> str:
    """Admin criado no terminal (cadastra o MFA no primeiro login, como no bootstrap)."""
    user = state.users.create("adm", SENHA, Role.ADMIN, ["*"], ["*"])
    secret = pyotp.random_base32()
    state.users.set_pending_totp(user.id, secret)
    state.users.enable_totp(user.id, 0)
    r = client.post("/api/auth/login", json={"username": "adm", "password": SENHA})
    r = client.post(
        "/api/auth/totp",
        json={"code": pyotp.TOTP(secret).now()},
        headers={"X-CSRF-Token": r.json()["csrf"]},
    )
    assert r.status_code == 200, r.text
    csrf: str = r.json()["csrf"]
    return csrf


def _token(url: str) -> str:
    assert "#convite=" in url
    return url.split("#convite=", 1)[1]


# --- armazenamento ---------------------------------------------------------------------


def test_token_uso_unico_expira_e_so_o_hash_no_banco(db: Database) -> None:
    uid = UserStore(db).create("ana", None, Role.OPERATOR).id
    store = InviteStore(db, ttl_s=60)
    token, expires = store.create(uid, "adm", now=1000)
    assert expires == 1060
    assert token not in "\n".join(db._conn.iterdump())  # só o SHA-256 fica guardado
    inv = store.get(token, now=1001)
    assert inv is not None and inv.user_id == uid
    assert store.get(token, now=1061) is None  # expirou
    assert store.get("x" * 40, now=1001) is None
    assert store.consume(inv, now=1002)
    assert not store.consume(inv, now=1003)  # uso único
    assert store.get(token, now=1004) is None


def test_novo_convite_invalida_o_anterior(db: Database) -> None:
    uid = UserStore(db).create("ana", None, Role.OPERATOR).id
    store = InviteStore(db)
    old, _ = store.create(uid, "adm")
    new, _ = store.create(uid, "adm")
    assert store.get(old) is None and store.get(new) is not None


def test_segredo_totp_estavel_entre_recargas(db: Database) -> None:
    uid = UserStore(db).create("ana", None, Role.OPERATOR).id
    store = InviteStore(db)
    token, _ = store.create(uid, "adm")
    first = store.totp_secret(store.get(token))  # type: ignore[arg-type]
    assert store.totp_secret(store.get(token)) == first  # type: ignore[arg-type]


def test_conta_sem_senha_nao_entra(db: Database) -> None:
    users = UserStore(db)
    users.create("ana", None, Role.OPERATOR)
    assert users.authenticate("ana", "") is None
    assert users.authenticate("ana", SENHA) is None


# --- fluxo completo pela API ---------------------------------------------------------------


def test_admin_cria_usuario_e_pessoa_aceita_o_convite(state: AppState) -> None:
    with TestClient(create_app(state=state), base_url=BASE) as admin:
        csrf = _admin(admin, state)
        r = admin.post(
            "/api/admin/users",
            json={"username": "ana", "role": "operator", "groups": ["web"], "actions": ["*"]},
            headers={"X-CSRF-Token": csrf},
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert "password" not in body
        assert body["invite"]["url"].startswith("https://obsmap.exemplo/#convite=")
        assert body["self_enroll"] is False and body["invite_until"] is not None
        token = _token(body["invite"]["url"])

    with TestClient(create_app(state=state), base_url=BASE) as anon:
        info = anon.post("/api/invite/check", json={"token": token}).json()
        assert info["username"] == "ana" and info["mfa_required"] is True
        assert info["uri"].startswith("otpauth://")
        code = pyotp.TOTP(info["secret"]).now()

        bad = anon.post("/api/invite/accept", json={"token": token, "password": "curta"})
        assert bad.status_code == 400  # senha fraca
        bad = anon.post(
            "/api/invite/accept", json={"token": token, "password": NOVA, "code": "000000"}
        )
        assert bad.status_code == 400  # código errado

        ok = anon.post("/api/invite/accept", json={"token": token, "password": NOVA, "code": code})
        assert ok.status_code == 200, ok.text
        again = anon.post(
            "/api/invite/accept", json={"token": token, "password": NOVA, "code": code}
        )
        assert again.status_code == 404  # uso único

        # agora entra com a senha que ELA escolheu + MFA já cadastrado
        r = anon.post("/api/auth/login", json={"username": "ana", "password": NOVA})
        assert r.status_code == 200 and r.json()["next"] == "totp"

    log = state.settings.audit_path.read_text(encoding="utf-8")
    assert "admin.invite_created" in log and "auth.invite_accepted" in log
    assert token not in log and NOVA not in log  # nem token nem senha na auditoria


def test_leitor_aceita_convite_sem_mfa(state: AppState) -> None:
    with TestClient(create_app(state=state), base_url=BASE) as c:
        csrf = _admin(c, state)
        url = c.post(
            "/api/admin/users",
            json={"username": "leo", "role": "reader", "groups": ["*"]},
            headers={"X-CSRF-Token": csrf},
        ).json()["invite"]["url"]
        token = _token(url)
        info = c.post("/api/invite/check", json={"token": token}).json()
        assert info["mfa_required"] is False and "secret" not in info
        assert (
            c.post("/api/invite/accept", json={"token": token, "password": NOVA}).status_code == 200
        )


def test_conta_de_convite_nao_cadastra_mfa_pelo_login(state: AppState) -> None:
    """A brecha antiga: com a senha de um operador sem TOTP, cadastrar o próprio autenticador."""
    user = state.users.create("ana", SENHA, Role.OPERATOR, self_enroll=False)
    with TestClient(create_app(state=state), base_url=BASE) as c:
        r = c.post("/api/auth/login", json={"username": "ana", "password": SENHA})
        assert r.json()["next"] == "invite"
        h = {"X-CSRF-Token": r.json()["csrf"]}
        assert c.post("/api/auth/totp/setup", headers=h).status_code == 403
        assert c.get("/api/inventory").status_code == 401  # e não entra sem MFA
    assert state.users.get(user.id).self_enroll is False  # type: ignore[union-attr]


def test_resetar_acesso_derruba_sessoes_e_gera_convite(state: AppState) -> None:
    ana = state.users.create("ana", SENHA, Role.OPERATOR)
    state.users.set_pending_totp(ana.id, pyotp.random_base32())
    state.users.enable_totp(ana.id, 0)
    sess, _ = state.sessions.create(ana.id, "", "", mfa_ok=True)
    with TestClient(create_app(state=state), base_url=BASE) as c:
        csrf = _admin(c, state)
        r = c.post(f"/api/admin/users/{ana.id}/invite", headers={"X-CSRF-Token": csrf})
        assert r.status_code == 200
        assert r.json()["totp_enabled"] is False and "invite" in r.json()
        me = state.users.get_by_username("adm")
        assert me is not None
        own = c.post(f"/api/admin/users/{me.id}/invite", headers={"X-CSRF-Token": csrf})
        assert own.status_code == 400  # não reseta o próprio acesso
    assert state.sessions.get(sess) is None


def test_token_errado_conta_no_rate_limit(state: AppState) -> None:
    with TestClient(create_app(state=state), base_url=BASE) as c:
        codes = [
            c.post("/api/invite/check", json={"token": "t" * 40}).status_code for _ in range(25)
        ]
    assert codes[0] == 404 and codes[-1] == 429


def test_usuario_desativado_nao_usa_convite(state: AppState) -> None:
    ana = state.users.create("ana", None, Role.OPERATOR, self_enroll=False)
    token, _ = state.invites.create(ana.id, "adm")
    state.users.set_disabled(ana.id, True)
    with TestClient(create_app(state=state), base_url=BASE) as c:
        assert c.post("/api/invite/check", json={"token": token}).status_code == 404


def test_cli_invite(state: AppState, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    state.users.create("ana", SENHA, Role.OPERATOR)
    monkeypatch.setenv("OBSMAP_DATA_DIR", str(state.settings.data_dir))
    monkeypatch.setenv("OBSMAP_PUBLIC_URL", "https://obsmap.exemplo")
    assert cli.main(["invite", "ana"]) == 0
    out = capsys.readouterr().out
    token = _token(out.strip().splitlines()[-1])
    assert state.invites.get(token, now=time.time()) is not None
    assert state.users.get_by_username("ana").self_enroll is False  # type: ignore[union-attr]
