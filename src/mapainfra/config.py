"""Configuração lida de variáveis de ambiente (prefixo MAPA_)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ConfigError(ValueError):
    pass


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} precisa ser inteiro") from exc


@dataclass(frozen=True)
class Limits:
    max_targets_per_run: int = 10
    global_concurrency: int = 8
    per_user_concurrency: int = 2
    max_output_bytes: int = 64 * 1024
    default_timeout_s: int = 60
    max_timeout_s: int = 600


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    inventory_path: Path
    actions_path: Path
    credentials_path: Path
    public_url: str = "http://localhost:8000"
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    login_window_minutes: int = 15
    login_max_failures_per_user: int = 5
    login_max_failures_per_ip: int = 20
    limits: Limits = field(default_factory=Limits)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "mapa.db"

    @property
    def audit_path(self) -> Path:
        return self.data_dir / "audit.log"

    def validate(self) -> None:
        parts = urlsplit(self.public_url)
        if parts.scheme not in {"http", "https"}:
            raise ConfigError("MAPA_PUBLIC_URL precisa ser http(s)://...")
        if parts.scheme == "http" and (parts.hostname or "") not in LOOPBACK_HOSTS:
            raise ConfigError(
                "HTTPS é obrigatório fora de localhost: use https:// em MAPA_PUBLIC_URL "
                "(termine TLS num proxy reverso ou no uvicorn)."
            )
        lim = self.limits
        if (
            min(
                lim.max_targets_per_run,
                lim.global_concurrency,
                lim.per_user_concurrency,
                lim.max_output_bytes,
                lim.default_timeout_s,
            )
            < 1
            or lim.default_timeout_s > lim.max_timeout_s
        ):
            raise ConfigError("limites de execução inválidos")


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("MAPA_DATA_DIR", "data"))
    limits = Limits(
        max_targets_per_run=_int("MAPA_MAX_TARGETS", Limits.max_targets_per_run),
        global_concurrency=_int("MAPA_GLOBAL_CONCURRENCY", Limits.global_concurrency),
        per_user_concurrency=_int("MAPA_USER_CONCURRENCY", Limits.per_user_concurrency),
        max_output_bytes=_int("MAPA_MAX_OUTPUT_BYTES", Limits.max_output_bytes),
        default_timeout_s=_int("MAPA_DEFAULT_TIMEOUT", Limits.default_timeout_s),
        max_timeout_s=_int("MAPA_MAX_TIMEOUT", Limits.max_timeout_s),
    )
    settings = Settings(
        data_dir=data_dir,
        inventory_path=Path(os.environ.get("MAPA_INVENTORY", "examples/inventory.yaml")),
        actions_path=Path(os.environ.get("MAPA_ACTIONS", "examples/actions.yaml")),
        credentials_path=Path(
            os.environ.get("MAPA_CREDENTIALS", str(data_dir / "credentials.yaml"))
        ),
        public_url=os.environ.get("MAPA_PUBLIC_URL", "http://localhost:8000"),
        session_idle_minutes=_int("MAPA_SESSION_IDLE_MINUTES", 30),
        session_absolute_hours=_int("MAPA_SESSION_ABSOLUTE_HOURS", 12),
        limits=limits,
    )
    settings.validate()
    return settings
