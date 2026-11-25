"""Configuração lida de variáveis de ambiente (prefixo OBSMAP_)."""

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
class PrometheusSettings:
    url: str = ""  # vazio = sem fonte de dados (mapa fica cinza)
    token_file: Path | None = None  # bearer token (exige https)
    ca_file: Path | None = None
    verify_tls: bool = True
    timeout_s: float = 5.0
    instance_label: str = "instance"

    def validate(self) -> None:
        if not self.url:
            return
        parts = urlsplit(self.url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ConfigError("OBSMAP_PROMETHEUS_URL precisa ser http(s)://host[:porta]")
        if parts.username or parts.password:
            raise ConfigError("não coloque credenciais na URL; use OBSMAP_PROMETHEUS_TOKEN_FILE")
        if self.token_file and parts.scheme != "https":
            raise ConfigError("token do Prometheus só pode ser enviado por https")
        if not 0 < self.timeout_s <= 60:
            raise ConfigError("OBSMAP_PROMETHEUS_TIMEOUT fora do intervalo (0, 60]")


@dataclass(frozen=True)
class ZabbixSettings:
    url: str = ""  # ex.: https://zabbix.interno/zabbix (o painel chama <url>/api_jsonrpc.php)
    token_file: Path | None = None  # token de API do Zabbix (obrigatório; usuário só leitura)
    ca_file: Path | None = None
    verify_tls: bool = True
    timeout_s: float = 5.0
    host_label: str = "zabbix_host"  # labels.<isto> no inventário = nome técnico do host

    def validate(self) -> None:
        if not self.url:
            return
        parts = urlsplit(self.url)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ConfigError("OBSMAP_ZABBIX_URL precisa ser http(s)://host[:porta][/caminho]")
        if parts.username or parts.password:
            raise ConfigError("não coloque credenciais na URL; use OBSMAP_ZABBIX_TOKEN_FILE")
        if self.token_file is None:
            raise ConfigError("OBSMAP_ZABBIX_TOKEN_FILE é obrigatório (token de API do Zabbix)")
        # o token vai em toda requisição: só em https, exceto para um Zabbix local (dev)
        if parts.scheme != "https" and parts.hostname not in LOOPBACK_HOSTS:
            raise ConfigError("o token do Zabbix só pode ser enviado por https")
        if not 0 < self.timeout_s <= 60:
            raise ConfigError("OBSMAP_ZABBIX_TIMEOUT fora do intervalo (0, 60]")


@dataclass(frozen=True)
class Thresholds:
    """Percentual a partir do qual o nó fica amarelo (warning) no mapa."""

    cpu: float = 90.0
    memory: float = 90.0
    disk: float = 90.0


@dataclass(frozen=True)
class ObservabilitySettings:
    metrics_port: int = 0  # 0 = desligado; porta separada só para /metrics
    metrics_addr: str = "127.0.0.1"
    log_json: bool = True
    log_level: str = "INFO"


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
    prometheus: PrometheusSettings = field(default_factory=PrometheusSettings)
    zabbix: ZabbixSettings = field(default_factory=ZabbixSettings)
    thresholds: Thresholds = field(default_factory=Thresholds)
    health_interval_s: int = 10
    observability: ObservabilitySettings = field(default_factory=ObservabilitySettings)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "obsmap.db"

    @property
    def audit_path(self) -> Path:
        return self.data_dir / "audit.log"

    def validate(self) -> None:
        parts = urlsplit(self.public_url)
        if parts.scheme not in {"http", "https"}:
            raise ConfigError("OBSMAP_PUBLIC_URL precisa ser http(s)://...")
        if parts.scheme == "http" and (parts.hostname or "") not in LOOPBACK_HOSTS:
            raise ConfigError(
                "HTTPS é obrigatório fora de localhost: use https:// em OBSMAP_PUBLIC_URL "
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
        self.prometheus.validate()
        self.zabbix.validate()
        if self.prometheus.url and self.zabbix.url:
            raise ConfigError(
                "defina só uma fonte de dados: OBSMAP_PROMETHEUS_URL ou OBSMAP_ZABBIX_URL"
            )
        if not 2 <= self.health_interval_s <= 300:
            raise ConfigError("OBSMAP_HEALTH_INTERVAL precisa estar entre 2 e 300 segundos")
        if not 0 <= self.observability.metrics_port <= 65535:
            raise ConfigError("OBSMAP_METRICS_PORT inválida")


def _float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} precisa ser número") from exc


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    if raw.lower() in {"1", "true", "sim", "yes", "on"}:
        return True
    if raw.lower() in {"0", "false", "nao", "não", "no", "off"}:
        return False
    raise ConfigError(f"{name} precisa ser true/false")


def _opt_path(name: str) -> Path | None:
    raw = os.environ.get(name)
    return Path(raw) if raw else None


def load_settings() -> Settings:
    data_dir = Path(os.environ.get("OBSMAP_DATA_DIR", "data"))
    limits = Limits(
        max_targets_per_run=_int("OBSMAP_MAX_TARGETS", Limits.max_targets_per_run),
        global_concurrency=_int("OBSMAP_GLOBAL_CONCURRENCY", Limits.global_concurrency),
        per_user_concurrency=_int("OBSMAP_USER_CONCURRENCY", Limits.per_user_concurrency),
        max_output_bytes=_int("OBSMAP_MAX_OUTPUT_BYTES", Limits.max_output_bytes),
        default_timeout_s=_int("OBSMAP_DEFAULT_TIMEOUT", Limits.default_timeout_s),
        max_timeout_s=_int("OBSMAP_MAX_TIMEOUT", Limits.max_timeout_s),
    )
    settings = Settings(
        data_dir=data_dir,
        inventory_path=Path(os.environ.get("OBSMAP_INVENTORY", "examples/inventory.yaml")),
        actions_path=Path(os.environ.get("OBSMAP_ACTIONS", "examples/actions.yaml")),
        credentials_path=Path(
            os.environ.get("OBSMAP_CREDENTIALS", str(data_dir / "credentials.yaml"))
        ),
        public_url=os.environ.get("OBSMAP_PUBLIC_URL", "http://localhost:8000"),
        session_idle_minutes=_int("OBSMAP_SESSION_IDLE_MINUTES", 30),
        session_absolute_hours=_int("OBSMAP_SESSION_ABSOLUTE_HOURS", 12),
        limits=limits,
        prometheus=PrometheusSettings(
            url=os.environ.get("OBSMAP_PROMETHEUS_URL", "").rstrip("/"),
            token_file=_opt_path("OBSMAP_PROMETHEUS_TOKEN_FILE"),
            ca_file=_opt_path("OBSMAP_PROMETHEUS_CA_FILE"),
            verify_tls=_bool("OBSMAP_PROMETHEUS_VERIFY_TLS", True),
            timeout_s=_float("OBSMAP_PROMETHEUS_TIMEOUT", 5.0),
            instance_label=os.environ.get("OBSMAP_PROMETHEUS_INSTANCE_LABEL", "instance"),
        ),
        zabbix=ZabbixSettings(
            url=os.environ.get("OBSMAP_ZABBIX_URL", "").rstrip("/"),
            token_file=_opt_path("OBSMAP_ZABBIX_TOKEN_FILE"),
            ca_file=_opt_path("OBSMAP_ZABBIX_CA_FILE"),
            verify_tls=_bool("OBSMAP_ZABBIX_VERIFY_TLS", True),
            timeout_s=_float("OBSMAP_ZABBIX_TIMEOUT", 5.0),
            host_label=os.environ.get("OBSMAP_ZABBIX_HOST_LABEL", "zabbix_host"),
        ),
        thresholds=Thresholds(
            cpu=_float("OBSMAP_WARN_CPU", 90.0),
            memory=_float("OBSMAP_WARN_MEMORY", 90.0),
            disk=_float("OBSMAP_WARN_DISK", 90.0),
        ),
        health_interval_s=_int("OBSMAP_HEALTH_INTERVAL", 10),
        observability=ObservabilitySettings(
            metrics_port=_int("OBSMAP_METRICS_PORT", 0),
            metrics_addr=os.environ.get("OBSMAP_METRICS_ADDR", "127.0.0.1"),
            log_json=_bool("OBSMAP_LOG_JSON", True),
            log_level=os.environ.get("OBSMAP_LOG_LEVEL", "INFO").upper(),
        ),
    )
    settings.validate()
    return settings
