"""Marcações de operação sobre um nó: "estou vendo" e janela de manutenção.

Não mudam o que a fonte de dados diz (o status continua vindo do Prometheus/Zabbix): são
uma camada de coordenação da equipe, mostrada junto do status.

- **Estou vendo**: quem está cuidando do nó agora. Uma pessoa por nó; quem marca de novo
  assume. Some sozinha quando o nó volta a ficar ok, ou quando a pessoa libera.
- **Manutenção**: o nó sai da contagem de problemas e da parede até a hora marcada. Sempre
  tem fim (no máximo `MAX_MAINTENANCE_H`) e motivo, para não virar um jeito de esconder
  problema para sempre.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from obsmap.db import Database

MAX_NOTE = 200
MAX_MAINTENANCE_H = 168  # 7 dias
MIN_MAINTENANCE_MIN = 5


class MarkError(ValueError):
    pass


@dataclass(frozen=True)
class Ack:
    node: str
    username: str
    note: str
    since: float

    def to_dict(self) -> dict[str, Any]:
        return {"by": self.username, "note": self.note, "since": self.since}


@dataclass(frozen=True)
class Maintenance:
    node: str
    username: str
    reason: str
    since: float
    until: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "by": self.username,
            "reason": self.reason,
            "since": self.since,
            "until": self.until,
        }


def _text(value: str, field: str, required: bool) -> str:
    value = " ".join(value.split())  # sem quebra de linha nem espaço repetido
    if required and not value:
        raise MarkError(f"{field} é obrigatório")
    if len(value) > MAX_NOTE:
        raise MarkError(f"{field}: no máximo {MAX_NOTE} caracteres")
    return value


class MarkStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    # --- estou vendo ------------------------------------------------------------------

    def ack(
        self, node: str, user_id: int, username: str, note: str = "", now: float | None = None
    ) -> Ack:
        now = time.time() if now is None else now
        note = _text(note, "observação", required=False)
        self.db.execute(
            "INSERT INTO acks (node, user_id, username, note, created_at) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(node) DO UPDATE SET user_id = excluded.user_id, "
            "username = excluded.username, note = excluded.note, created_at = excluded.created_at",
            (node, user_id, username, note, now),
        )
        return Ack(node, username, note, now)

    def release(self, node: str) -> Ack | None:
        current = self.acks().get(node)
        if current is not None:
            self.db.execute("DELETE FROM acks WHERE node = ?", (node,))
        return current

    def acks(self) -> dict[str, Ack]:
        rows = self.db.query("SELECT node, username, note, created_at FROM acks")
        return {r["node"]: Ack(r["node"], r["username"], r["note"], r["created_at"]) for r in rows}

    # --- manutenção -------------------------------------------------------------------

    def start_maintenance(
        self,
        node: str,
        user_id: int,
        username: str,
        reason: str,
        minutes: int,
        now: float | None = None,
    ) -> Maintenance:
        now = time.time() if now is None else now
        reason = _text(reason, "motivo", required=True)
        if not MIN_MAINTENANCE_MIN <= minutes <= MAX_MAINTENANCE_H * 60:
            raise MarkError(f"duração entre {MIN_MAINTENANCE_MIN} min e {MAX_MAINTENANCE_H} h")
        until = now + minutes * 60
        self.db.execute(
            "INSERT INTO maintenance (node, user_id, username, reason, created_at, ends_at) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(node) DO UPDATE SET "
            "user_id = excluded.user_id, username = excluded.username, reason = excluded.reason, "
            "created_at = excluded.created_at, ends_at = excluded.ends_at",
            (node, user_id, username, reason, now, until),
        )
        return Maintenance(node, username, reason, now, until)

    def end_maintenance(self, node: str, now: float | None = None) -> Maintenance | None:
        current = self.maintenance(now).get(node)
        self.db.execute("DELETE FROM maintenance WHERE node = ?", (node,))
        return current

    def maintenance(self, now: float | None = None) -> dict[str, Maintenance]:
        """Só as janelas em andamento; as vencidas são ignoradas (e apagadas em `purge`)."""
        now = time.time() if now is None else now
        rows = self.db.query(
            "SELECT node, username, reason, created_at, ends_at FROM maintenance WHERE ends_at > ?",
            (now,),
        )
        return {
            r["node"]: Maintenance(
                r["node"], r["username"], r["reason"], r["created_at"], r["ends_at"]
            )
            for r in rows
        }

    def purge(self, now: float | None = None) -> list[Maintenance]:
        """Apaga janelas vencidas e devolve quais eram (para auditar o fim automático)."""
        now = time.time() if now is None else now
        rows = self.db.query(
            "SELECT node, username, reason, created_at, ends_at FROM maintenance "
            "WHERE ends_at <= ?",
            (now,),
        )
        if rows:
            self.db.execute("DELETE FROM maintenance WHERE ends_at <= ?", (now,))
        return [
            Maintenance(r["node"], r["username"], r["reason"], r["created_at"], r["ends_at"])
            for r in rows
        ]

    # --- visão ------------------------------------------------------------------------

    def decorate(self, view: dict[str, Any], now: float | None = None) -> dict[str, Any]:
        """Acrescenta `ack` e `maintenance` a cada nó da visão de saúde."""
        acks, maint = self.acks(), self.maintenance(now)
        for name, node in view.get("nodes", {}).items():
            a, m = acks.get(name), maint.get(name)
            node["ack"] = a.to_dict() if a else None
            node["maintenance"] = m.to_dict() if m else None
        return view
