"""Rate limit de login persistente (SQLite), por IP e por usuário."""

from __future__ import annotations

import threading
import time

from obsmap.db import Database

# Tentativa num IP já bloqueado: no máximo uma linha de auditoria por minuto por IP (com a
# contagem das suprimidas). Sem isso, um atacante sem login encheria o disco de auditoria.
BLOCKED_AUDIT_INTERVAL_S = 60
_MAX_TRACKED_IPS = 10_000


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
        # em memória de propósito: só regula o volume de log; o bloqueio é persistente
        self._blocked_seen: dict[str, tuple[float, int]] = {}
        self._blocked_lock = threading.Lock()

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

    def blocked_audit(self, ip: str, now: float | None = None) -> int | None:
        """Tentativa bloqueada: devolve quantas foram suprimidas desde a última linha de
        auditoria deste IP (grave agora), ou None (não grave: já gravou neste minuto)."""
        now = time.time() if now is None else now
        with self._blocked_lock:
            last, suppressed = self._blocked_seen.get(ip, (0.0, 0))
            if now - last < BLOCKED_AUDIT_INTERVAL_S:
                self._blocked_seen[ip] = (last, suppressed + 1)
                return None
            if len(self._blocked_seen) >= _MAX_TRACKED_IPS:  # limita a memória
                cutoff = now - BLOCKED_AUDIT_INTERVAL_S
                self._blocked_seen = {k: v for k, v in self._blocked_seen.items() if v[0] >= cutoff}
            self._blocked_seen[ip] = (now, 0)
            return suppressed

    def clear_user(self, username: str) -> None:
        """Após login completo (senha + MFA) zera o contador do usuário; o do IP fica."""
        user_key, _ = self._keys(username, "")
        self.db.execute("DELETE FROM login_failures WHERE key = ?", (user_key,))
