"""Banco SQLite: usuários, permissões, sessões, tentativas de login, chaves de host, execuções."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from obsmap.fsutil import create_private_file, ensure_private_dir

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('reader', 'operator', 'admin')),
    totp_secret     TEXT,
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    totp_last_step  INTEGER NOT NULL DEFAULT 0,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at      REAL NOT NULL,
    -- 1 = pode cadastrar o TOTP no primeiro login com senha (contas criadas no terminal).
    -- 0 = só pelo link de convite (contas criadas/resetadas pela interface).
    self_enroll     INTEGER NOT NULL DEFAULT 1
);

-- Convites de uso único (só o SHA-256 do token fica guardado).
CREATE TABLE IF NOT EXISTS invites (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_by   TEXT NOT NULL,
    created_at   REAL NOT NULL,
    expires_at   REAL NOT NULL,
    used_at      REAL,
    totp_secret  TEXT
);
CREATE INDEX IF NOT EXISTS invites_user ON invites(user_id);

-- Permissões por grupo de servidores e por ação. '*' = todos.
CREATE TABLE IF NOT EXISTS grants (
    user_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind     TEXT NOT NULL CHECK (kind IN ('group', 'action')),
    value    TEXT NOT NULL,
    PRIMARY KEY (user_id, kind, value)
);

-- Guardamos só o SHA-256 do token: vazamento do banco não entrega sessões válidas.
CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    mfa_ok       INTEGER NOT NULL DEFAULT 0,
    created_at   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    ip           TEXT,
    user_agent   TEXT
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);

-- Falhas de login persistentes (sobrevivem a reinício). key = 'ip:...' ou 'user:...'.
CREATE TABLE IF NOT EXISTS login_failures (
    key  TEXT NOT NULL,
    ts   REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS login_failures_key_ts ON login_failures(key, ts);

-- Chaves de host SSH (TOFU), indexadas pelo nome do nó no inventário.
CREATE TABLE IF NOT EXISTS host_keys (
    node        TEXT PRIMARY KEY,
    public_key  TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    first_seen  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id            TEXT PRIMARY KEY,
    requester_id  INTEGER NOT NULL REFERENCES users(id),
    action_id     TEXT NOT NULL,
    params_json   TEXT NOT NULL,
    targets_json  TEXT NOT NULL,
    status        TEXT NOT NULL,
    approver_id   INTEGER REFERENCES users(id),
    created_at    REAL NOT NULL,
    finished_at   REAL,
    results_json  TEXT,
    verify_json   TEXT
);
CREATE INDEX IF NOT EXISTS runs_created ON runs(created_at);

-- Último elo da auditoria: permite detectar truncamento do arquivo.
CREATE TABLE IF NOT EXISTS audit_head (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    seq   INTEGER NOT NULL,
    hash  TEXT NOT NULL
);
"""


class Database:
    """Conexão SQLite compartilhada, serializada por lock (carga baixa, escritas curtas)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        ensure_private_dir(path.parent)
        create_private_file(path)
        self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.executescript(SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Migrações aditivas de bancos criados por versões anteriores."""
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(runs)")}
        if "verify_json" not in cols:  # etapa 3: verificação pós-runbook
            self._conn.execute("ALTER TABLE runs ADD COLUMN verify_json TEXT")
        user_cols = {r[1] for r in self._conn.execute("PRAGMA table_info(users)")}
        if "self_enroll" not in user_cols:  # convites de uso único
            self._conn.execute(
                "ALTER TABLE users ADD COLUMN self_enroll INTEGER NOT NULL DEFAULT 1"
            )

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        """Transação explícita: commit no fim, rollback em exceção."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def query(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            row: sqlite3.Row | None = self._conn.execute(sql, params).fetchone()
            return row

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> int:
        """Executa uma escrita isolada e devolve rowcount."""
        with self._lock:
            return self._conn.execute(sql, params).rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()
