"""Sessões guardadas no servidor, revogáveis. O cookie leva só um token aleatório."""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass

from obsmap.db import Database

# Prefixo __Host-: o navegador só aceita o cookie com Secure, Path=/ e sem Domain, então um
# subdomínio (ou um HTTP no mesmo host) não consegue plantar/sobrescrever a sessão.
COOKIE_NAME = "__Host-obsmap_session"


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


DISPLAY = "display"  # sessão da TV (papel tela): validade própria, mais longa


@dataclass(frozen=True)
class Session:
    token_hash: str
    user_id: int
    csrf_token: str
    mfa_ok: bool
    created_at: float
    last_seen: float
    kind: str = ""


class SessionStore:
    def __init__(
        self,
        db: Database,
        idle_s: int,
        absolute_s: int,
        display_idle_s: int | None = None,
        display_absolute_s: int | None = None,
    ) -> None:
        self.db = db
        self.idle_s = idle_s
        self.absolute_s = absolute_s
        self.display_idle_s = display_idle_s if display_idle_s is not None else idle_s
        self.display_absolute_s = (
            display_absolute_s if display_absolute_s is not None else absolute_s
        )

    def limits(self, kind: str) -> tuple[int, int]:
        """(ociosidade máxima, idade máxima) em segundos para o tipo de sessão."""
        if kind == DISPLAY:
            return self.display_idle_s, self.display_absolute_s
        return self.idle_s, self.absolute_s

    def create(
        self, user_id: int, ip: str, user_agent: str, mfa_ok: bool, kind: str = ""
    ) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        now = time.time()
        self.db.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, mfa_ok, created_at, "
            "last_seen, ip, user_agent, kind) VALUES (?,?,?,?,?,?,?,?,?)",
            (_hash(token), user_id, csrf, int(mfa_ok), now, now, ip, user_agent[:200], kind),
        )
        return token, Session(_hash(token), user_id, csrf, mfa_ok, now, now, kind)

    def get(self, token: str | None, now: float | None = None) -> Session | None:
        """Busca e renova a sessão. Expirada (ociosa ou absoluta) é apagada."""
        if not token:
            return None
        now = time.time() if now is None else now
        th = _hash(token)
        row = self.db.one("SELECT * FROM sessions WHERE token_hash = ?", (th,))
        if row is None:
            return None
        kind = row["kind"] or ""
        idle_s, absolute_s = self.limits(kind)
        if now - row["last_seen"] > idle_s or now - row["created_at"] > absolute_s:
            self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (th,))
            return None
        self.db.execute("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, th))
        return Session(
            th,
            int(row["user_id"]),
            row["csrf_token"],
            bool(row["mfa_ok"]),
            float(row["created_at"]),
            now,
            kind,
        )

    def mark_mfa_ok(self, session: Session) -> tuple[str, Session]:
        """MFA concluído: emite token NOVO (evita fixação de sessão) e apaga o antigo."""
        row = self.db.one(
            "SELECT ip, user_agent FROM sessions WHERE token_hash = ?", (session.token_hash,)
        )
        self.revoke_hash(session.token_hash)
        ip = row["ip"] if row else ""
        ua = row["user_agent"] if row else ""
        # sempre sessão comum: MFA é de operador/admin, nunca da tela
        return self.create(session.user_id, ip or "", ua or "", mfa_ok=True)

    def revoke(self, token: str) -> None:
        self.revoke_hash(_hash(token))

    def revoke_hash(self, token_hash: str) -> None:
        self.db.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def revoke_all(self, user_id: int) -> int:
        return self.db.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    def purge_expired(self, now: float | None = None) -> int:
        now = time.time() if now is None else now
        d_idle, d_abs = self.limits(DISPLAY)
        return self.db.execute(
            "DELETE FROM sessions WHERE "
            "(kind != ? AND (last_seen < ? OR created_at < ?)) OR "
            "(kind = ? AND (last_seen < ? OR created_at < ?))",
            (
                DISPLAY,
                now - self.idle_s,
                now - self.absolute_s,
                DISPLAY,
                now - d_idle,
                now - d_abs,
            ),
        )
