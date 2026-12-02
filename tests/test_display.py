"""Papel tela (TV do NOC): só o mapa, sessão longa e separada, migração do banco."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from obsmap.config import ConfigError, Settings
from obsmap.db import Database
from obsmap.security.sessions import DISPLAY, SessionStore
from obsmap.security.users import Role, UserStore
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState
from obsmap.web.stream import event_stream

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"
BASE = "https://testserver"


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nada.yaml",
    )
    st = build_state(settings, runners={})
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url=BASE) as c:
        yield c


def _login(client: TestClient, name: str) -> tuple[str, str]:
    r = client.post("/api/auth/login", json={"username": name, "password": SENHA})
    assert r.status_code == 200, r.text
    return r.json()["csrf"], r.headers["set-cookie"]


def test_tela_entra_sem_mfa_com_cookie_persistente(client: TestClient, state: AppState) -> None:
    state.users.create("tv-noc", SENHA, Role.DISPLAY, groups=["web"])
    r = client.post("/api/auth/login", json={"username": "tv-noc", "password": SENHA})
    assert r.status_code == 200 and r.json()["next"] is None and r.json()["role"] == "display"
    cookie = r.headers["set-cookie"].lower()
    assert f"max-age={30 * 86400}" in cookie  # sobrevive a reinício do navegador da TV
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    row = state.db.one("SELECT kind FROM sessions")
    assert row is not None and row["kind"] == DISPLAY


def test_leitor_continua_com_cookie_de_sessao(client: TestClient, state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["*"])
    _, cookie = _login(client, "leitor")
    assert "max-age" not in cookie.lower()


def test_tela_ve_so_o_mapa_dos_grupos_permitidos(client: TestClient, state: AppState) -> None:
    state.users.create("tv-noc", SENHA, Role.DISPLAY, groups=["web"])
    csrf, _ = _login(client, "tv-noc")
    inv = client.get("/api/inventory").json()
    assert {n["group"] for n in inv["nodes"]} == {"web"}
    assert all("credential_ok" not in n and "address" not in n for n in inv["nodes"])
    assert set(client.get("/api/health").json()["nodes"]) == {n["name"] for n in inv["nodes"]}
    assert client.get("/api/history").status_code == 200
    # todo o resto é recusado (nível abaixo de leitor)
    for path in ("/api/runs", "/api/actions", "/api/audit", "/api/admin/users"):
        assert client.get(path).status_code == 403, path
    r = client.post(
        "/api/runs",
        json={"action": "uptime", "targets": ["web-01"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 403
    assert client.get("/api/auth/me").json()["role"] == "display"


def test_acao_nunca_fica_na_tela(state: AppState) -> None:
    u = state.users.create("tv", SENHA, Role.DISPLAY, groups=["*"], actions=["*"])
    assert u.actions == frozenset()
    state.users.set_grants(u.id, ["web"], ["uptime"])
    assert state.users.get(u.id).actions == frozenset()  # type: ignore[union-attr]
    op = state.users.create("op", SENHA, Role.OPERATOR, groups=["*"], actions=["*"])
    state.users.set_role(op.id, Role.DISPLAY)
    after = state.users.get(op.id)
    assert after is not None and after.actions == frozenset() and after.groups == {"*"}
    assert not after.can_execute("web", "uptime")


def test_admin_cria_tela_sem_mfa_no_convite(client: TestClient, state: AppState) -> None:
    import pyotp

    admin = state.users.create("chefe", SENHA, Role.ADMIN, groups=["*"], actions=["*"])
    secret = pyotp.random_base32()
    state.users.set_pending_totp(admin.id, secret)
    state.users.enable_totp(admin.id, 0)
    r = client.post("/api/auth/login", json={"username": "chefe", "password": SENHA})
    r = client.post(
        "/api/auth/totp",
        json={"code": pyotp.TOTP(secret).now()},
        headers={"X-CSRF-Token": r.json()["csrf"]},
    )
    csrf = r.json()["csrf"]
    r = client.post(
        "/api/admin/users",
        json={"username": "tv-sala", "role": "display", "groups": ["web"], "actions": ["*"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201, r.text
    assert r.json()["actions"] == []
    token = r.json()["invite"]["url"].split("#convite=")[1]
    info = client.post("/api/invite/check", json={"token": token}).json()
    assert info["mfa_required"] is False


def test_sessao_da_tela_dura_mais_e_tem_limite(db: Database) -> None:
    store = SessionStore(db, idle_s=1800, absolute_s=12 * 3600, display_idle_s=72 * 3600,
                         display_absolute_s=30 * 86400)  # fmt: skip
    users = UserStore(db)
    tv = users.create("tv", SENHA, Role.DISPLAY)
    pessoa = users.create("pessoa", SENHA, Role.READER)
    t_tv, s_tv = store.create(tv.id, "ip", "ua", mfa_ok=True, kind=DISPLAY)
    t_p, _ = store.create(pessoa.id, "ip", "ua", mfa_ok=True)
    t0 = s_tv.created_at
    # 2 h parado: a sessão comum caiu (30 min), a da TV não
    assert store.get(t_p, now=t0 + 2 * 3600) is None
    assert store.get(t_tv, now=t0 + 2 * 3600) is not None
    # TV desligada no fim de semana (60 h): ainda vale; 4 dias parada: cai
    assert store.get(t_tv, now=t0 + 62 * 3600) is not None
    assert store.get(t_tv, now=t0 + 62 * 3600 + 4 * 86400) is None
    # mesmo em uso contínuo, a idade máxima (30 dias) obriga login novo
    t_tv, _ = store.create(tv.id, "ip", "ua", mfa_ok=True, kind=DISPLAY)
    start = store.get(t_tv)
    assert start is not None
    now = start.created_at
    while now < start.created_at + 30 * 86400:  # usada todo dia: a ociosidade nunca vence
        now += 86400
        assert store.get(t_tv, now=now) is not None
    assert store.get(t_tv, now=now + 1) is None


def test_limpeza_respeita_o_tipo_de_sessao(db: Database) -> None:
    store = SessionStore(db, 1800, 12 * 3600, 72 * 3600, 30 * 86400)
    users = UserStore(db)
    tv = users.create("tv", SENHA, Role.DISPLAY)
    p = users.create("pessoa", SENHA, Role.READER)
    _, s = store.create(tv.id, "ip", "ua", mfa_ok=True, kind=DISPLAY)
    store.create(p.id, "ip", "ua", mfa_ok=True)
    assert store.purge_expired(now=s.created_at + 3600) == 1  # só a comum
    assert store.purge_expired(now=s.created_at + 80 * 3600) == 1  # agora a da TV


def test_sessao_e_papel_precisam_combinar(client: TestClient, state: AppState) -> None:
    """Defesa extra: mesmo se o papel mudar sem derrubar a sessão (bug futuro), a sessão
    longa da TV não vale para outro papel, e vice-versa."""
    tv = state.users.create("tv", SENHA, Role.DISPLAY, groups=["*"])
    _login(client, "tv")
    state.db.execute("UPDATE users SET role = 'reader' WHERE id = ?", (tv.id,))
    assert client.get("/api/inventory").status_code == 401
    assert state.db.one("SELECT COUNT(*) AS n FROM sessions")["n"] == 0  # type: ignore[index]

    leitor = state.users.create("leitor", SENHA, Role.READER, groups=["*"])
    _login(client, "leitor")
    state.db.execute("UPDATE users SET role = 'display' WHERE id = ?", (leitor.id,))
    assert client.get("/api/inventory").status_code == 401


def test_stream_da_tela_nao_avisa_execucoes(state: AppState) -> None:
    tv = state.users.create("tv", SENHA, Role.DISPLAY, groups=["*"])
    token, _ = state.sessions.create(tv.id, "ip", "ua", mfa_ok=True, kind=DISPLAY)

    async def main() -> list[str]:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(state, state.hub, token, tv.id, heartbeat_s=0.05)
        got = [await anext(gen), await anext(gen)]
        state.audit.append("run.requested", "alguem", {"run": "x"})
        got.append(await asyncio.wait_for(anext(gen), 2))
        await gen.aclose()
        return got

    chunks = asyncio.run(main())
    assert chunks[1].startswith("event: health")
    assert chunks[2].startswith(":")  # só o batimento, nada de "runs"


def test_stream_recusa_sessao_comum_de_conta_tela(state: AppState) -> None:
    tv = state.users.create("tv", SENHA, Role.DISPLAY, groups=["*"])
    token, _ = state.sessions.create(tv.id, "ip", "ua", mfa_ok=True)  # kind comum

    async def main() -> str:
        gen = event_stream(state, state.hub, token, tv.id)
        await anext(gen)
        return await anext(gen)

    assert asyncio.run(main()).startswith("event: expired")


OLD_USERS = """
CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('reader', 'operator', 'admin')),
    totp_secret     TEXT,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at      REAL NOT NULL,
    self_enroll     INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE grants (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind     TEXT NOT NULL CHECK (kind IN ('group', 'action')),
    value    TEXT NOT NULL,
    PRIMARY KEY (user_id, kind, value)
);
CREATE TABLE sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    mfa_ok       INTEGER NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    ip           TEXT,
    user_agent   TEXT
);
INSERT INTO users VALUES (7, 'ana', 'hash', 'operator', 'SEGREDO', 1, 42, 0, 1.0, 0);
INSERT INTO grants VALUES (7, 'group', 'web'), (7, 'action', 'uptime');
INSERT INTO sessions VALUES ('h', 7, 'c', 1, 1.0, 1.0, 'ip', 'ua');
"""


def test_migracao_de_banco_antigo_aceita_tela_e_preserva_dados(tmp_path: Path) -> None:
    path = tmp_path / "data" / "obsmap.db"
    path.parent.mkdir()
    old = sqlite3.connect(path)
    old.executescript(OLD_USERS)
    old.commit()
    old.close()

    db = Database(path)  # migra ao abrir
    try:
        users = UserStore(db)
        ana = users.get(7)
        assert ana is not None and ana.role is Role.OPERATOR and ana.totp_enabled
        assert ana.groups == {"web"} and ana.actions == {"uptime"} and not ana.self_enroll
        row = db.one("SELECT totp_secret, totp_last_step FROM users WHERE id = 7")
        assert row is not None and (row["totp_secret"], row["totp_last_step"]) == ("SEGREDO", 42)
        sess = db.one("SELECT kind FROM sessions WHERE token_hash = 'h'")
        assert sess is not None and sess["kind"] == ""
        users.create("tv", SENHA, Role.DISPLAY)  # o CHECK novo aceita
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO users (username, password_hash, role, created_at) "
                "VALUES ('x', 'h', 'root', 1)"
            )
        # chaves estrangeiras continuam valendo depois da troca de tabela
        db.execute("DELETE FROM users WHERE id = 7")
        assert db.one("SELECT COUNT(*) AS n FROM grants")["n"] == 0  # type: ignore[index]
        assert db.one("SELECT COUNT(*) AS n FROM sessions")["n"] == 0  # type: ignore[index]
    finally:
        db.close()
    Database(path).close()  # segunda abertura: nada a migrar, sem erro


@pytest.mark.parametrize(
    ("days", "idle", "ok"),
    [(30, 72, True), (0, 1, False), (91, 72, False), (1, 25, False), (2, 48, True)],
)
def test_validacao_da_sessao_da_tela(tmp_path: Path, days: int, idle: int, ok: bool) -> None:
    s = Settings(
        data_dir=tmp_path,
        inventory_path=tmp_path,
        actions_path=tmp_path,
        credentials_path=tmp_path,
        display_session_days=days,
        display_idle_hours=idle,
    )
    if ok:
        s.validate()
    else:
        with pytest.raises(ConfigError):
            s.validate()
