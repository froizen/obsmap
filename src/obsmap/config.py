"""Configuração lida de variáveis de ambiente (prefixo OBSMAP_)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MAX_PROMQL = 4000  # consultas personalizadas (OBSMAP_PROMETHEUS_QUERY_*)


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


def _is_local_or_https(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return True
    return parts.scheme == "http" and (parts.hostname or "") in LOOPBACK_HOSTS


# Valores de `amr` (RFC 8176) que provam um segundo fator no provedor de identidade.
DEFAULT_SSO_AMR = frozenset({"mfa", "otp", "hwk", "swk", "sc", "fpt", "face", "iris", "pop"})
LOCAL_LOGIN_MODES = frozenset({"all", "admin-only"})


@dataclass(frozen=True)
class SsoSettings:
    """Login único por OpenID Connect (code + PKCE). Vazio = desligado."""

    issuer: str = ""
    client_id: str = ""
    client_secret_file: Path | None = None
    redirect_url: str = ""  # vazio: OBSMAP_PUBLIC_URL + /api/auth/sso/callback
    mappings_path: Path | None = None  # sso.yaml: grupos do provedor -> papel e permissões
    name: str = "SSO"  # texto do botão "Entrar com ..."
    scopes: str = "openid profile email"
    username_claim: str = "preferred_username"
    groups_claim: str = "groups"
    # "totp": depois do SSO, operador e admin confirmam o TOTP do painel (vale com qualquer
    # provedor). "idp": confia no MFA do provedor, desde que o token prove (amr/acr).
    mfa: str = "totp"
    mfa_amr: frozenset[str] = DEFAULT_SSO_AMR
    mfa_acr: frozenset[str] = frozenset()
    timeout_s: float = 10.0

    @property
    def enabled(self) -> bool:
        return bool(self.issuer)

    def callback_url(self, public_url: str) -> str:
        return self.redirect_url or public_url.rstrip("/") + "/api/auth/sso/callback"

    def validate(self, public_url: str) -> None:
        if not self.enabled:
            return
        if not _is_local_or_https(self.issuer):
            raise ConfigError("OBSMAP_OIDC_ISSUER precisa ser https:// (http só em localhost)")
        if not self.client_id:
            raise ConfigError("defina OBSMAP_OIDC_CLIENT_ID")
        if self.client_secret_file is None:
            raise ConfigError("defina OBSMAP_OIDC_CLIENT_SECRET_FILE (o segredo fica num arquivo)")
        if self.mappings_path is None:
            raise ConfigError("defina OBSMAP_SSO_MAPPINGS (sso.yaml: quem entra e com que papel)")
        if not _is_local_or_https(self.callback_url(public_url)):
            raise ConfigError(
                "OBSMAP_OIDC_REDIRECT_URL precisa ser https:// (http só em localhost)"
            )
        if self.mfa not in {"totp", "idp"}:
            raise ConfigError("OBSMAP_OIDC_MFA precisa ser totp ou idp")
        if self.mfa == "idp" and not (self.mfa_amr or self.mfa_acr):
            raise ConfigError("com OBSMAP_OIDC_MFA=idp, defina OBSMAP_OIDC_MFA_AMR ou _ACR")
        if "openid" not in self.scopes.split():
            raise ConfigError("OBSMAP_OIDC_SCOPES precisa incluir openid")
        for name, claim in (("USERNAME", self.username_claim), ("GROUPS", self.groups_claim)):
            if not re.fullmatch(r"[A-Za-z0-9_:.\-/]{1,100}", claim):
                raise ConfigError(f"OBSMAP_OIDC_{name}_CLAIM inválido")
        if not 1 <= self.timeout_s <= 60:
            raise ConfigError("OBSMAP_OIDC_TIMEOUT precisa estar entre 1 e 60 segundos")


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
    # PromQL próprio por métrica (vazio = padrão para node_exporter/windows_exporter).
    # Vem da configuração do servidor, nunca do navegador; precisa agregar pelo instance_label.
    query_up: str = ""
    query_cpu: str = ""
    query_memory: str = ""
    query_disk: str = ""

    def custom_queries(self) -> dict[str, str]:
        """Só as consultas personalizadas: {"up"|"cpu"|"memory"|"disk": PromQL}."""
        raw = {
            "up": self.query_up,
            "cpu": self.query_cpu,
            "memory": self.query_memory,
            "disk": self.query_disk,
        }
        return {k: v.strip() for k, v in raw.items() if v.strip()}

    def validate(self) -> None:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", self.instance_label):
            raise ConfigError("OBSMAP_PROMETHEUS_INSTANCE_LABEL precisa ser um nome de label")
        for name, promql in self.custom_queries().items():
            env = f"OBSMAP_PROMETHEUS_QUERY_{name.upper()}"
            if len(promql) > MAX_PROMQL:
                raise ConfigError(f"{env} passa de {MAX_PROMQL} caracteres")
            if any(ord(c) < 32 and c not in "\t\n" for c in promql):
                raise ConfigError(f"{env} tem caractere de controle")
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


# Tipos de notificação (OBSMAP_NOTIFY_EVENTS). Alertas da infra NÃO estão aqui de propósito:
# quem avisa alerta é o Alertmanager/Zabbix; o obsmap avisa o que só ele sabe.
NOTIFY_EVENTS = frozenset({"approval", "run", "run_failed", "security"})
DEFAULT_NOTIFY_EVENTS = frozenset({"approval", "run_failed", "security"})
_CHAT_ID = re.compile(r"-?\d{1,20}|@[A-Za-z0-9_]{5,64}")


def https_or_loopback(url: str, what: str) -> None:
    """Segredo (token, URL de webhook) só trafega por https, exceto para localhost (dev)."""
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ConfigError(f"{what} precisa ser http(s)://host[...]")
    if parts.username or parts.password:
        raise ConfigError(f"{what}: não coloque usuário/senha na URL")
    if parts.scheme != "https" and parts.hostname not in LOOPBACK_HOSTS:
        raise ConfigError(f"{what} precisa ser https (http só para localhost)")


@dataclass(frozen=True)
class NotifySettings:
    """Notificações do que só o obsmap sabe: aprovação pendente, resultado de runbook, segurança."""

    telegram_token_file: Path | None = None  # token do bot (arquivo, como os demais segredos)
    telegram_chat_id: str = ""  # id numérico do chat/grupo ou @canal
    telegram_api: str = "https://api.telegram.org"
    webhook_url_file: Path | None = None  # a URL de webhook (Slack etc.) costuma ser segredo
    webhook_secret_file: Path | None = None  # opcional: assina o corpo com HMAC-SHA256
    events: frozenset[str] = DEFAULT_NOTIFY_EVENTS
    timeout_s: float = 10.0

    @property
    def enabled(self) -> bool:
        return self.telegram_token_file is not None or self.webhook_url_file is not None

    def validate(self) -> None:
        unknown = self.events - NOTIFY_EVENTS
        if unknown:
            raise ConfigError(
                f"OBSMAP_NOTIFY_EVENTS: desconhecido(s) {', '.join(sorted(unknown))} "
                f"(válidos: {', '.join(sorted(NOTIFY_EVENTS))})"
            )
        if (self.telegram_token_file is None) != (not self.telegram_chat_id):
            raise ConfigError(
                "Telegram precisa de OBSMAP_NOTIFY_TELEGRAM_TOKEN_FILE e "
                "OBSMAP_NOTIFY_TELEGRAM_CHAT_ID juntos"
            )
        if self.telegram_chat_id and not _CHAT_ID.fullmatch(self.telegram_chat_id):
            raise ConfigError("OBSMAP_NOTIFY_TELEGRAM_CHAT_ID: use o id numérico ou @canal")
        if self.telegram_token_file is not None:
            https_or_loopback(self.telegram_api, "OBSMAP_NOTIFY_TELEGRAM_API")
        if self.webhook_secret_file is not None and self.webhook_url_file is None:
            raise ConfigError(
                "OBSMAP_NOTIFY_WEBHOOK_SECRET_FILE exige OBSMAP_NOTIFY_WEBHOOK_URL_FILE"
            )
        if not 0 < self.timeout_s <= 60:
            raise ConfigError("OBSMAP_NOTIFY_TIMEOUT fora do intervalo (0, 60]")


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
    # papel tela (TV do NOC): sessão longa, só leitura do mapa. A ociosidade cobre a TV
    # desligada no fim de semana; a idade máxima obriga um login novo de tempos em tempos.
    display_session_days: int = 30
    display_idle_hours: int = 72
    login_window_minutes: int = 15
    login_max_failures_per_user: int = 5
    login_max_failures_per_ip: int = 20
    limits: Limits = field(default_factory=Limits)
    prometheus: PrometheusSettings = field(default_factory=PrometheusSettings)
    zabbix: ZabbixSettings = field(default_factory=ZabbixSettings)
    thresholds: Thresholds = field(default_factory=Thresholds)
    health_interval_s: int = 10
    observability: ObservabilitySettings = field(default_factory=ObservabilitySettings)
    notify: NotifySettings = field(default_factory=NotifySettings)
    # Modo só leitura (piloto): runbooks, credenciais e executores nem são carregados, e o
    # servidor recusa qualquer execução. Mapa, parede, "estou vendo" e manutenção funcionam.
    read_only: bool = False
    # Descobertos, não gerenciados: alvos do Prometheus fora do inventário (só admin vê).
    discovery: bool = True
    sso: SsoSettings = field(default_factory=SsoSettings)
    # "admin-only": com SSO, só admin (acesso de emergência) e conta tela entram com senha
    local_login: str = "all"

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
        self.notify.validate()
        if not 1 <= self.display_session_days <= 90:
            raise ConfigError("OBSMAP_DISPLAY_SESSION_DAYS precisa estar entre 1 e 90")
        if not 1 <= self.display_idle_hours <= self.display_session_days * 24:
            raise ConfigError(
                "OBSMAP_DISPLAY_IDLE_HOURS precisa ser ao menos 1 e no máximo a validade da sessão"
            )
        if not 2 <= self.health_interval_s <= 300:
            raise ConfigError("OBSMAP_HEALTH_INTERVAL precisa estar entre 2 e 300 segundos")
        if not 0 <= self.observability.metrics_port <= 65535:
            raise ConfigError("OBSMAP_METRICS_PORT inválida")
        self.sso.validate(self.public_url)
        if self.local_login not in LOCAL_LOGIN_MODES:
            raise ConfigError("OBSMAP_LOCAL_LOGIN precisa ser all ou admin-only")
        if self.local_login == "admin-only" and not self.sso.enabled:
            raise ConfigError("OBSMAP_LOCAL_LOGIN=admin-only só faz sentido com SSO ligado")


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


def _words(name: str, default: frozenset[str]) -> frozenset[str]:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return frozenset(w for w in re.split(r"[,\s]+", raw) if w)


def _events(name: str) -> frozenset[str]:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return DEFAULT_NOTIFY_EVENTS
    return frozenset(e.strip() for e in raw.split(",") if e.strip())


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
        display_session_days=_int("OBSMAP_DISPLAY_SESSION_DAYS", 30),
        display_idle_hours=_int("OBSMAP_DISPLAY_IDLE_HOURS", 72),
        limits=limits,
        prometheus=PrometheusSettings(
            url=os.environ.get("OBSMAP_PROMETHEUS_URL", "").rstrip("/"),
            token_file=_opt_path("OBSMAP_PROMETHEUS_TOKEN_FILE"),
            ca_file=_opt_path("OBSMAP_PROMETHEUS_CA_FILE"),
            verify_tls=_bool("OBSMAP_PROMETHEUS_VERIFY_TLS", True),
            timeout_s=_float("OBSMAP_PROMETHEUS_TIMEOUT", 5.0),
            instance_label=os.environ.get("OBSMAP_PROMETHEUS_INSTANCE_LABEL", "instance"),
            query_up=os.environ.get("OBSMAP_PROMETHEUS_QUERY_UP", ""),
            query_cpu=os.environ.get("OBSMAP_PROMETHEUS_QUERY_CPU", ""),
            query_memory=os.environ.get("OBSMAP_PROMETHEUS_QUERY_MEMORY", ""),
            query_disk=os.environ.get("OBSMAP_PROMETHEUS_QUERY_DISK", ""),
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
        read_only=_bool("OBSMAP_READ_ONLY", False),
        discovery=_bool("OBSMAP_DISCOVERY", True),
        observability=ObservabilitySettings(
            metrics_port=_int("OBSMAP_METRICS_PORT", 0),
            metrics_addr=os.environ.get("OBSMAP_METRICS_ADDR", "127.0.0.1"),
            log_json=_bool("OBSMAP_LOG_JSON", True),
            log_level=os.environ.get("OBSMAP_LOG_LEVEL", "INFO").upper(),
        ),
        notify=NotifySettings(
            telegram_token_file=_opt_path("OBSMAP_NOTIFY_TELEGRAM_TOKEN_FILE"),
            telegram_chat_id=os.environ.get("OBSMAP_NOTIFY_TELEGRAM_CHAT_ID", "").strip(),
            telegram_api=os.environ.get(
                "OBSMAP_NOTIFY_TELEGRAM_API", "https://api.telegram.org"
            ).rstrip("/"),
            webhook_url_file=_opt_path("OBSMAP_NOTIFY_WEBHOOK_URL_FILE"),
            webhook_secret_file=_opt_path("OBSMAP_NOTIFY_WEBHOOK_SECRET_FILE"),
            events=_events("OBSMAP_NOTIFY_EVENTS"),
            timeout_s=_float("OBSMAP_NOTIFY_TIMEOUT", 10.0),
        ),
        sso=SsoSettings(
            issuer=os.environ.get("OBSMAP_OIDC_ISSUER", "").strip().rstrip("/"),
            client_id=os.environ.get("OBSMAP_OIDC_CLIENT_ID", "").strip(),
            client_secret_file=_opt_path("OBSMAP_OIDC_CLIENT_SECRET_FILE"),
            redirect_url=os.environ.get("OBSMAP_OIDC_REDIRECT_URL", "").strip(),
            mappings_path=_opt_path("OBSMAP_SSO_MAPPINGS"),
            name=os.environ.get("OBSMAP_OIDC_NAME", "SSO").strip()[:40] or "SSO",
            scopes=os.environ.get("OBSMAP_OIDC_SCOPES", "openid profile email"),
            username_claim=os.environ.get("OBSMAP_OIDC_USERNAME_CLAIM", "preferred_username"),
            groups_claim=os.environ.get("OBSMAP_OIDC_GROUPS_CLAIM", "groups"),
            mfa=os.environ.get("OBSMAP_OIDC_MFA", "totp").strip().lower(),
            mfa_amr=_words("OBSMAP_OIDC_MFA_AMR", DEFAULT_SSO_AMR),
            mfa_acr=_words("OBSMAP_OIDC_MFA_ACR", frozenset()),
            timeout_s=_float("OBSMAP_OIDC_TIMEOUT", 10.0),
        ),
        local_login=os.environ.get("OBSMAP_LOCAL_LOGIN", "all").strip().lower(),
    )
    settings.validate()
    return settings
