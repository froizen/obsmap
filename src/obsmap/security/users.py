"""Usuários, papéis e permissões (RBAC por grupo de servidores e por ação)."""

from __future__ import annotations

import builtins
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass, field
from enum import StrEnum

from obsmap.db import Database
from obsmap.security import passwords

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,31}$")
WILDCARD = "*"


class Role(StrEnum):
    # "tela": conta da TV do NOC. Só vê o mapa (saúde dos grupos permitidos); não vê
    # execuções, auditoria nem usuários. É o nível mais baixo: toda rota que exige leitor
    # (ou mais) já a recusa, e só as rotas do mapa a aceitam explicitamente.
    DISPLAY = "display"
    READER = "reader"
    OPERATOR = "operator"
    ADMIN = "admin"

    @property
    def level(self) -> int:
        return {"display": 0, "reader": 1, "operator": 2, "admin": 3}[self.value]

    @property
    def requires_mfa(self) -> bool:
        return self in (Role.OPERATOR, Role.ADMIN)


@dataclass(frozen=True)
class User:
    id: int
    username: str
    role: Role
    totp_enabled: bool
    disabled: bool
    groups: frozenset[str] = field(default_factory=frozenset)
    actions: frozenset[str] = field(default_factory=frozenset)
    self_enroll: bool = True  # pode cadastrar o TOTP no 1º login (senão, só por convite)
    sso: bool = False  # conta do SSO: papel e permissões vêm do sso.yaml, sem senha local

    def has_group(self, group: str) -> bool:
        return WILDCARD in self.groups or group in self.groups

    def has_action(self, action_id: str) -> bool:
        return WILDCARD in self.actions or action_id in self.actions

    def can_view_group(self, group: str) -> bool:
        return self.role is Role.ADMIN or self.has_group(group)

    def can_execute(self, group: str, action_id: str) -> bool:
        """Operador/admin com permissão explícita no grupo do alvo e na ação."""
        return (
            self.role.level >= Role.OPERATOR.level
            and self.has_group(group)
            and self.has_action(action_id)
        )


class UserError(ValueError):
    pass


class UserStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(
        self,
        username: str,
        password: str | None,
        role: Role,
        groups: list[str] | None = None,
        actions: list[str] | None = None,
        self_enroll: bool = True,
    ) -> User:
        """`password=None`: conta sem senha utilizável, até alguém aceitar um convite."""
        username = username.lower()
        if not USERNAME_RE.match(username):
            raise UserError("nome de usuário inválido (a-z, 0-9, . _ -; 2 a 32 caracteres)")
        pw_hash = passwords.hash_password(
            password if password is not None else secrets.token_urlsafe(48)
        )
        with self.db.tx() as c:
            if c.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone():
                raise UserError("usuário já existe")
            cur = c.execute(
                "INSERT INTO users (username, password_hash, role, created_at, self_enroll) "
                "VALUES (?,?,?,?,?)",
                (username, pw_hash, role.value, time.time(), int(self_enroll)),
            )
            user_id = int(cur.lastrowid or 0)
        self.set_grants(user_id, groups or [], actions or [])
        user = self.get(user_id)
        assert user is not None
        return user

    def set_grants(self, user_id: int, groups: list[str], actions: list[str]) -> None:
        with self.db.tx() as c:
            row = c.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is not None and row["role"] == Role.DISPLAY.value:
                actions = []  # a tela não executa nada, venha de onde vier o pedido
            c.execute("DELETE FROM grants WHERE user_id = ?", (user_id,))
            c.executemany(
                "INSERT INTO grants (user_id, kind, value) VALUES (?,?,?)",
                [(user_id, "group", g) for g in set(groups)]
                + [(user_id, "action", a) for a in set(actions)],
            )

    def _load(self, r: sqlite3.Row | None) -> User | None:
        if r is None:
            return None
        grants = self.db.query("SELECT kind, value FROM grants WHERE user_id = ?", (r["id"],))
        return User(
            id=int(r["id"]),
            username=r["username"],
            role=Role(r["role"]),
            totp_enabled=bool(r["totp_enabled"]),
            disabled=bool(r["disabled"]),
            groups=frozenset(g["value"] for g in grants if g["kind"] == "group"),
            actions=frozenset(g["value"] for g in grants if g["kind"] == "action"),
            self_enroll=bool(r["self_enroll"]),
            sso=r["sso_subject"] is not None,
        )

    def get(self, user_id: int) -> User | None:
        return self._load(self.db.one("SELECT * FROM users WHERE id = ?", (user_id,)))

    def get_by_username(self, username: str) -> User | None:
        return self._load(
            self.db.one("SELECT * FROM users WHERE username = ?", (username.lower(),))
        )

    def list(self) -> list[User]:
        rows = self.db.query("SELECT * FROM users ORDER BY username")
        return [u for u in (self._load(r) for r in rows) if u is not None]

    def authenticate(self, username: str, password: str) -> User | None:
        """Confere a senha com tempo constante (existindo ou não o usuário)."""
        row = self.db.one(
            "SELECT id, password_hash, disabled FROM users WHERE username = ?",
            (username.lower(),),
        )
        ok = passwords.verify_password(row["password_hash"] if row else None, password)
        if not ok or row is None or row["disabled"]:
            return None
        return self.get(int(row["id"]))

    # --- SSO ----------------------------------------------------------------

    def get_by_sso(self, issuer: str, subject: str) -> User | None:
        return self._load(
            self.db.one(
                "SELECT * FROM users WHERE sso_issuer = ? AND sso_subject = ?", (issuer, subject)
            )
        )

    def create_sso(
        self,
        username: str,
        issuer: str,
        subject: str,
        role: Role,
        groups: builtins.list[str],
        actions: builtins.list[str],
    ) -> User:
        """Conta do SSO: sem senha utilizável (só entra pelo provedor) e TOTP próprio no 1º
        login, se o MFA for o do painel."""
        user = self.create(username, None, role, groups, actions, self_enroll=True)
        self.db.execute(
            "UPDATE users SET sso_issuer = ?, sso_subject = ? WHERE id = ?",
            (issuer, subject, user.id),
        )
        loaded = self.get(user.id)
        assert loaded is not None
        return loaded

    def sync_sso(
        self, user_id: int, role: Role, groups: builtins.list[str], actions: builtins.list[str]
    ) -> None:
        """A cada login: papel e permissões voltam a ser os do sso.yaml."""
        self.set_role(user_id, role)
        self.set_grants(user_id, groups, actions)

    def set_password(self, user_id: int, password: str) -> None:
        pw_hash = passwords.hash_password(password)
        self.db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (pw_hash, user_id))

    def invalidate_password(self, user_id: int) -> None:
        """Troca a senha por uma aleatória que ninguém conhece (reset de acesso: a senha antiga,
        talvez vazada, para de valer; a nova vem pelo convite)."""
        self.set_password(user_id, secrets.token_urlsafe(48))

    def set_role(self, user_id: int, role: Role) -> None:
        with self.db.tx() as c:
            c.execute("UPDATE users SET role = ? WHERE id = ?", (role.value, user_id))
            if role is Role.DISPLAY:
                c.execute("DELETE FROM grants WHERE user_id = ? AND kind = 'action'", (user_id,))

    def set_self_enroll(self, user_id: int, allowed: bool) -> None:
        self.db.execute("UPDATE users SET self_enroll = ? WHERE id = ?", (int(allowed), user_id))

    def set_disabled(self, user_id: int, disabled: bool) -> None:
        self.db.execute("UPDATE users SET disabled = ? WHERE id = ?", (int(disabled), user_id))

    # --- TOTP ---------------------------------------------------------------

    def totp_state(self, user_id: int) -> tuple[str | None, bool, int]:
        row = self.db.one(
            "SELECT totp_secret, totp_enabled, totp_last_step FROM users WHERE id = ?",
            (user_id,),
        )
        if row is None:
            return None, False, 0
        return row["totp_secret"], bool(row["totp_enabled"]), int(row["totp_last_step"])

    def set_pending_totp(self, user_id: int, secret: str) -> None:
        """Grava segredo ainda não confirmado (só vale após enable_totp)."""
        self.db.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 0, totp_last_step = 0 WHERE id = ?",
            (secret, user_id),
        )

    def enable_totp(self, user_id: int, step: int) -> None:
        self.db.execute(
            "UPDATE users SET totp_enabled = 1, totp_last_step = ? WHERE id = ?", (step, user_id)
        )

    def record_totp_step(self, user_id: int, step: int) -> bool:
        """Grava o passo usado; falha (False) se outro login já usou esse passo ou posterior."""
        return (
            self.db.execute(
                "UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?",
                (step, user_id, step),
            )
            == 1
        )

    def reset_totp(self, user_id: int) -> None:
        self.db.execute(
            "UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0 "
            "WHERE id = ?",
            (user_id,),
        )
