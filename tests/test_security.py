from __future__ import annotations

import pyotp
import pytest

from mapainfra.db import Database
from mapainfra.security import passwords, totp
from mapainfra.security.ratelimit import LoginLimiter
from mapainfra.security.sessions import SessionStore
from mapainfra.security.users import Role, UserError, UserStore

SENHA = "senha-bem-comprida-1"


# --- senhas ---------------------------------------------------------------


def test_senha_curta_recusada() -> None:
    with pytest.raises(passwords.WeakPasswordError):
        passwords.hash_password("curta")


def test_hash_e_verificacao() -> None:
    h = passwords.hash_password(SENHA)
    assert SENHA not in h
    assert passwords.verify_password(h, SENHA)
    assert not passwords.verify_password(h, SENHA + "x")
    assert not passwords.verify_password(None, SENHA)


# --- usuários e RBAC --------------------------------------------------------


def test_criar_e_autenticar(db: Database) -> None:
    store = UserStore(db)
    u = store.create("Alice", SENHA, Role.OPERATOR, groups=["web"], actions=["uptime"])
    assert u.username == "alice"
    assert store.authenticate("alice", SENHA) == u
    assert store.authenticate("alice", "errada-errada-errada") is None
    assert store.authenticate("ninguem", SENHA) is None
    with pytest.raises(UserError):
        store.create("alice", SENHA, Role.READER)


def test_usuario_desativado_nao_autentica(db: Database) -> None:
    store = UserStore(db)
    u = store.create("bob", SENHA, Role.ADMIN)
    store.set_disabled(u.id, True)
    assert store.authenticate("bob", SENHA) is None


def test_nome_invalido(db: Database) -> None:
    with pytest.raises(UserError):
        UserStore(db).create("../etc", SENHA, Role.READER)


def test_permissoes(db: Database) -> None:
    store = UserStore(db)
    op = store.create("op", SENHA, Role.OPERATOR, groups=["web"], actions=["uptime"])
    leitor = store.create("leitor", SENHA, Role.READER, groups=["*"], actions=["*"])
    admin = store.create("adm", SENHA, Role.ADMIN, groups=["*"], actions=["*"])

    assert op.can_execute("web", "uptime")
    assert not op.can_execute("db", "uptime")  # grupo sem permissão
    assert not op.can_execute("web", "reboot")  # ação sem permissão
    assert not leitor.can_execute("web", "uptime")  # papel insuficiente
    assert admin.can_execute("db", "reboot")
    assert op.can_view_group("web") and not op.can_view_group("db")
    assert admin.can_view_group("qualquer")


# --- TOTP ---------------------------------------------------------------


def test_totp_valido_e_sem_reuso() -> None:
    secret = totp.new_secret()
    now = 1_000_000.0
    code = pyotp.TOTP(secret).at(now)
    step = totp.verify(secret, code, last_step=0, now=now)
    assert step is not None
    # mesmo código de novo: recusado
    assert totp.verify(secret, code, last_step=step, now=now) is None


def test_totp_invalido() -> None:
    secret = totp.new_secret()
    assert totp.verify(secret, "000000x", 0) is None
    assert totp.verify(secret, "abc", 0) is None
    far = pyotp.TOTP(secret).at(1_000_000.0 - 300)
    assert totp.verify(secret, far, 0, now=1_000_000.0) is None


def test_totp_passo_gravado_atomicamente(db: Database) -> None:
    store = UserStore(db)
    u = store.create("op", SENHA, Role.OPERATOR)
    store.set_pending_totp(u.id, totp.new_secret())
    store.enable_totp(u.id, step=10)
    assert store.record_totp_step(u.id, 11)
    assert not store.record_totp_step(u.id, 11)  # replay concorrente perde


# --- rate limit -------------------------------------------------------------


def test_rate_limit_por_usuario_persistente(db: Database) -> None:
    lim = LoginLimiter(db, window_s=900, max_per_user=3, max_per_ip=100)
    for _ in range(3):
        lim.record_failure("alice", "10.0.0.1", now=1000)
    assert lim.is_blocked("alice", "10.0.0.9", now=1001)
    # "reinício": nova instância lendo o mesmo banco continua bloqueada
    lim2 = LoginLimiter(db, window_s=900, max_per_user=3, max_per_ip=100)
    assert lim2.is_blocked("ALICE", "10.0.0.9", now=1001)
    # janela expirou
    assert not lim2.is_blocked("alice", "10.0.0.9", now=1000 + 901)


def test_rate_limit_por_ip(db: Database) -> None:
    lim = LoginLimiter(db, window_s=900, max_per_user=100, max_per_ip=2)
    lim.record_failure("a", "10.0.0.1", now=1000)
    lim.record_failure("b", "10.0.0.1", now=1000)
    assert lim.is_blocked("c", "10.0.0.1", now=1001)
    assert not lim.is_blocked("c", "10.0.0.2", now=1001)


def test_rate_limit_clear_user_mantem_ip(db: Database) -> None:
    lim = LoginLimiter(db, window_s=900, max_per_user=1, max_per_ip=1)
    lim.record_failure("a", "10.0.0.1", now=1000)
    lim.clear_user("a")
    assert not lim.is_blocked("a", "10.0.0.2", now=1001)
    assert lim.is_blocked("a", "10.0.0.1", now=1001)


# --- sessões ----------------------------------------------------------------


def _user(db: Database) -> int:
    return UserStore(db).create("op", SENHA, Role.OPERATOR).id


def test_sessao_criada_e_revogada(db: Database) -> None:
    store = SessionStore(db, idle_s=60, absolute_s=3600)
    token, _ = store.create(_user(db), "127.0.0.1", "pytest", mfa_ok=False)
    assert store.get(token) is not None
    store.revoke(token)
    assert store.get(token) is None  # logout invalida de verdade


def test_token_nao_fica_no_banco(db: Database) -> None:
    store = SessionStore(db, idle_s=60, absolute_s=3600)
    token, _ = store.create(_user(db), "127.0.0.1", "pytest", mfa_ok=False)
    dump = "\n".join(db._conn.iterdump())
    assert token not in dump


def test_sessao_expira_por_ociosidade_e_absoluta(db: Database) -> None:
    store = SessionStore(db, idle_s=60, absolute_s=100)
    uid = _user(db)
    t1, s1 = store.create(uid, "", "", mfa_ok=True)
    assert store.get(t1, now=s1.created_at + 61) is None
    t2, s2 = store.create(uid, "", "", mfa_ok=True)
    for dt in (50, 99):
        assert store.get(t2, now=s2.created_at + dt) is not None
    assert store.get(t2, now=s2.created_at + 101) is None


def test_mfa_rotaciona_token(db: Database) -> None:
    store = SessionStore(db, idle_s=60, absolute_s=3600)
    t1, s1 = store.create(_user(db), "", "", mfa_ok=False)
    t2, s2 = store.mark_mfa_ok(s1)
    assert t2 != t1 and s2.mfa_ok
    assert store.get(t1) is None


def test_revogar_todas(db: Database) -> None:
    store = SessionStore(db, idle_s=60, absolute_s=3600)
    uid = _user(db)
    tokens = [store.create(uid, "", "", mfa_ok=True)[0] for _ in range(3)]
    assert store.revoke_all(uid) == 3
    assert all(store.get(t) is None for t in tokens)
