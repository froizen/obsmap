"""Convites de uso único: a pessoa define a própria senha e cadastra o MFA pelo link.

Fecha a brecha do "primeiro login": sem convite, quem descobrisse a senha de um operador que
ainda não tinha cadastrado o TOTP podia cadastrar o próprio autenticador. Com convite:

- o admin cria a conta **sem senha** e recebe um link `.../#convite=<token>`;
- o token é aleatório (256 bits), vale por pouco tempo e uma vez só; o banco guarda só o
  SHA-256 (como nas sessões), e o token vai no *fragmento* da URL, que o navegador não envia
  ao servidor nem a outros sites (não aparece em log de acesso nem em Referer);
- gerar um convite novo invalida os anteriores do mesmo usuário.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass

from obsmap.db import Database
from obsmap.security import totp

INVITE_TTL_S = 24 * 3600


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class Invite:
    token_hash: str
    user_id: int
    created_by: str
    expires_at: float
    totp_secret: str | None


class InviteStore:
    def __init__(self, db: Database, ttl_s: int = INVITE_TTL_S) -> None:
        self.db = db
        self.ttl_s = ttl_s

    def create(self, user_id: int, created_by: str, now: float | None = None) -> tuple[str, float]:
        """Novo convite (invalida os anteriores do usuário). Devolve (token, expira_em)."""
        now = time.time() if now is None else now
        token = secrets.token_urlsafe(32)
        expires = now + self.ttl_s
        with self.db.tx() as c:
            c.execute("DELETE FROM invites WHERE user_id = ? AND used_at IS NULL", (user_id,))
            c.execute(
                "INSERT INTO invites (token_hash, user_id, created_by, created_at, expires_at) "
                "VALUES (?,?,?,?,?)",
                (_hash(token), user_id, created_by, now, expires),
            )
        return token, expires

    def get(self, token: str, now: float | None = None) -> Invite | None:
        """Convite válido (existe, não usado, não expirado) ou None."""
        now = time.time() if now is None else now
        if not token or len(token) > 200:
            return None
        row = self.db.one(
            "SELECT * FROM invites WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
            (_hash(token), now),
        )
        if row is None:
            return None
        return Invite(
            token_hash=row["token_hash"],
            user_id=int(row["user_id"]),
            created_by=row["created_by"],
            expires_at=float(row["expires_at"]),
            totp_secret=row["totp_secret"],
        )

    def totp_secret(self, invite: Invite) -> str:
        """Segredo TOTP do convite: gerado na primeira vez e mantido (recarregar a página não
        troca o código que a pessoa já adicionou no app)."""
        if invite.totp_secret:
            return invite.totp_secret
        secret = totp.new_secret()
        self.db.execute(
            "UPDATE invites SET totp_secret = ? WHERE token_hash = ? AND totp_secret IS NULL",
            (secret, invite.token_hash),
        )
        row = self.db.one(
            "SELECT totp_secret FROM invites WHERE token_hash = ?", (invite.token_hash,)
        )
        return str(row["totp_secret"]) if row else secret

    def consume(self, invite: Invite, now: float | None = None) -> bool:
        """Marca como usado. Falso se outro uso (concorrente) chegou antes ou se expirou."""
        now = time.time() if now is None else now
        return (
            self.db.execute(
                "UPDATE invites SET used_at = ? "
                "WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
                (now, invite.token_hash, now),
            )
            == 1
        )

    def pending_until(self, user_id: int, now: float | None = None) -> float | None:
        now = time.time() if now is None else now
        row = self.db.one(
            "SELECT MAX(expires_at) AS e FROM invites "
            "WHERE user_id = ? AND used_at IS NULL AND expires_at > ?",
            (user_id, now),
        )
        return float(row["e"]) if row and row["e"] is not None else None

    def revoke_for_user(self, user_id: int) -> None:
        self.db.execute("DELETE FROM invites WHERE user_id = ? AND used_at IS NULL", (user_id,))
