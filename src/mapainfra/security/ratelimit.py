"""Rate limit de login persistente (SQLite), por IP e por usuário."""

from __future__ import annotations

import time

from mapainfra.db import Database


class LoginLimiter:
    def __init__(
        self,
        db: Database,
        window_s: int,
        max_per_user: int,
        max_per_ip: int,
    ) -> None:
        self.db = db
        self.window_s = window_s
        self.max_per_user = max_per_user
        self.max_per_ip = max_per_ip

    @staticmethod
    def _keys(username: str, ip: str) -> tuple[str, str]:
        return f"user:{username.lower()}", f"ip:{ip}"

    def _count(self, key: str, since: float) -> int:
        row = self.db.one(
            "SELECT COUNT(*) AS n FROM login_failures WHERE key = ? AND ts >= ?", (key, since)
        )
        return int(row["n"]) if row else 0

    def is_blocked(self, username: str, ip: str, now: float | None = None) -> bool:
        now = time.time() if now is None else now
        since = now - self.window_s
        user_key, ip_key = self._keys(username, ip)
        return (
            self._count(user_key, since) >= self.max_per_user
            or self._count(ip_key, since) >= self.max_per_ip
        )

    def record_failure(self, username: str, ip: str, now: float | None = None) -> None:
        now = time.time() if now is None else now
        user_key, ip_key = self._keys(username, ip)
        with self.db.tx() as c:
            c.execute("DELETE FROM login_failures WHERE ts < ?", (now - self.window_s,))
            c.executemany(
                "INSERT INTO login_failures (key, ts) VALUES (?, ?)",
                [(user_key, now), (ip_key, now)],
            )

    def clear_user(self, username: str) -> None:
        """Após login completo (senha + MFA) zera o contador do usuário; o do IP fica."""
        user_key, _ = self._keys(username, "")
        self.db.execute("DELETE FROM login_failures WHERE key = ?", (user_key,))
