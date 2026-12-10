"""Fábrica da aplicação FastAPI."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from obsmap.actions import Catalog, load_catalog
from obsmap.audit import AuditLog
from obsmap.config import ConfigError, Settings, load_settings
from obsmap.credentials import Credentials, load_credentials
from obsmap.datasources import build_datasource, build_kube
from obsmap.datasources.base import Datasource
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.db import Database
from obsmap.discovery import DiscoveryService
from obsmap.executor.base import Runner
from obsmap.executor.manager import ExecutionManager
from obsmap.executor.ssh import HostKeyStore, SSHRunner
from obsmap.executor.winrm import WinRMRunner
from obsmap.fsutil import ensure_private_dir
from obsmap.health import HealthService
from obsmap.inventory import load_inventory
from obsmap.kubernetes import KubeSource
from obsmap.marks import MarkStore
from obsmap.notify import AuditTranslator, Notifier, build_channels
from obsmap.security.invites import InviteStore
from obsmap.security.oidc import OidcClient
from obsmap.security.ratelimit import LoginLimiter
from obsmap.security.sessions import SessionStore
from obsmap.security.sso import SsoError, load_mappings
from obsmap.security.sso_flow import SsoService
from obsmap.security.users import UserStore
from obsmap.telemetry import Telemetry, setup_logging
from obsmap.web import routes_api, routes_auth, routes_invite
from obsmap.web.hub import Hub
from obsmap.web.middleware import (
    HTTPSOnlyMiddleware,
    SecurityHeadersMiddleware,
    TelemetryMiddleware,
)
from obsmap.web.state import AppState

STATIC_DIR = Path(__file__).parent / "static"
log = logging.getLogger("obsmap")


def build_notifier(
    settings: Settings, db: Database, catalog: Catalog, telemetry: Telemetry, **kw: Any
) -> Notifier | None:
    """Notificador, se algum canal estiver configurado. `kw` repassa `transport` (testes)."""
    if not settings.notify.enabled:
        return None

    def run_info(run_id: str) -> dict[str, Any] | None:
        row = db.one("SELECT action_id, targets_json FROM runs WHERE id = ?", (run_id,))
        if row is None:
            return None
        return {"action": row["action_id"], "targets": json.loads(row["targets_json"])}

    return Notifier(
        build_channels(settings.notify, **kw),
        settings.notify.events,
        AuditTranslator(settings.public_url, catalog, run_info),
        telemetry.notifications,
    )


def build_state(
    settings: Settings,
    runners: dict[str, Runner] | None = None,
    datasource: Datasource | None = None,
    telemetry: Telemetry | None = None,
    notify_transport: httpx.AsyncBaseTransport | None = None,
    kube: KubeSource | None = None,
    discovery: DiscoveryService | None = None,
    sso_transport: httpx.AsyncBaseTransport | None = None,
) -> AppState:
    """Monta os objetos da aplicação. `datasource` e `runners` podem ser injetados (testes)."""
    ensure_private_dir(settings.data_dir)
    telemetry = telemetry or Telemetry()
    db = Database(settings.db_path)
    users = UserStore(db)
    audit = AuditLog(settings.audit_path, db)
    inventory = load_inventory(settings.inventory_path)
    host_keys = HostKeyStore(db)
    if settings.read_only:
        # nada que execute é carregado: sem runbooks, sem credenciais, sem SSH/WinRM
        catalog, credentials, runners = Catalog(actions=[]), Credentials(), {}
    else:
        catalog = load_catalog(settings.actions_path)
        credentials = load_credentials(settings.credentials_path)
        if runners is None:
            runners = {"linux": SSHRunner(host_keys), "windows": WinRMRunner()}
    manager = ExecutionManager(
        db,
        audit,
        users,
        inventory,
        catalog,
        credentials,
        settings.limits,
        runners,
        telemetry,
        read_only=settings.read_only,
    )
    ds = datasource if datasource is not None else build_datasource(settings)
    health = HealthService(
        ds,
        inventory,
        settings.thresholds,
        settings.health_interval_s,
        telemetry,
        kube if kube is not None else build_kube(settings, inventory),
    )
    manager.verifier = health.wait_for  # verificação pós-runbook reconsulta a fonte de dados
    manager.workloads = health.find_workload  # alvo de runbook de Kubernetes: retrato atual
    if discovery is None and settings.discovery and settings.prometheus.url:
        discovery = DiscoveryService(PrometheusDatasource(settings.prometheus), inventory)
    notifier = build_notifier(settings, db, catalog, telemetry, transport=notify_transport)
    if notifier is not None:
        audit.listeners.append(notifier.on_audit)
    sessions = SessionStore(
        db,
        settings.session_idle_minutes * 60,
        settings.session_absolute_hours * 3600,
        display_idle_s=settings.display_idle_hours * 3600,
        display_absolute_s=settings.display_session_days * 86400,
    )
    sso = build_sso(settings, db, users, sessions, inventory, catalog, sso_transport)
    hub = Hub()
    marks = MarkStore(db)
    audit.listeners.append(hub.on_audit)  # mudança de execução -> evento "runs" no stream
    # antes do aviso ao stream: a TV já recebe sem a manutenção vencida / o "estou vendo" resolvido
    health.listeners.append(lambda: tidy_marks(marks, health, audit))
    health.listeners.append(lambda: hub.bump("health"))
    return AppState(
        settings=settings,
        db=db,
        users=users,
        sessions=sessions,
        limiter=LoginLimiter(
            db,
            settings.login_window_minutes * 60,
            settings.login_max_failures_per_user,
            settings.login_max_failures_per_ip,
        ),
        audit=audit,
        inventory=inventory,
        catalog=catalog,
        credentials=credentials,
        host_keys=host_keys,
        manager=manager,
        health=health,
        telemetry=telemetry,
        invites=InviteStore(db),
        marks=marks,
        notifier=notifier,
        hub=hub,
        discovery=discovery,
        sso=sso,
    )


def build_sso(
    settings: Settings,
    db: Database,
    users: UserStore,
    sessions: SessionStore,
    inventory: Any,
    catalog: Catalog,
    transport: httpx.AsyncBaseTransport | None = None,
) -> SsoService | None:
    """SSO ligado: o sso.yaml é validado agora (grupo ou ação inexistente derruba o boot)."""
    if not settings.sso.enabled:
        return None
    assert settings.sso.mappings_path is not None
    try:
        mappings = load_mappings(settings.sso.mappings_path)
        actions = None if settings.read_only else {a.id for a in catalog.actions}
        mappings.check(set(inventory.groups), actions)
    except SsoError as e:
        raise ConfigError(f"sso: {e}") from e
    http = (
        httpx.AsyncClient(transport=transport, timeout=settings.sso.timeout_s)
        if transport is not None
        else None
    )
    client = OidcClient(settings.sso, settings.sso.callback_url(settings.public_url), http)
    return SsoService(settings.sso, db, users, sessions, mappings, client)


def tidy_marks(marks: MarkStore, health: HealthService, audit: AuditLog) -> None:
    """Depois de cada consulta: encerra manutenção vencida e libera "estou vendo" de nó ok."""
    for m in marks.purge():
        audit.append("node.maintenance_ended", None, {"node": m.node, "auto": True})
    if health.is_stale():
        return  # sem dado fresco não dá para dizer que o nó voltou
    for node, ack in marks.acks().items():
        if health.node(node).status == "ok":
            marks.release(node)
            audit.append(
                "node.ack_released", None, {"node": node, "by": ack.username, "auto": True}
            )


def create_app(settings: Settings | None = None, state: AppState | None = None) -> FastAPI:
    if state is None:
        settings = settings or load_settings()
        setup_logging(settings.observability.log_json, settings.observability.log_level)
        state = build_state(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        obs = state.settings.observability
        state.manager.mark_interrupted()
        state.sessions.purge_expired()
        state.audit.append(
            "app.started", None, {"version": _version(), "read_only": state.settings.read_only}
        )
        metrics_server = None
        if obs.metrics_port:
            from prometheus_client import start_http_server

            metrics_server, _ = start_http_server(
                obs.metrics_port, addr=obs.metrics_addr, registry=state.telemetry.registry
            )
            log.info(
                "métricas expostas", extra={"addr": obs.metrics_addr, "port": obs.metrics_port}
            )
        state.hub.bind(asyncio.get_running_loop())
        state.health.start()
        if state.notifier is not None:
            state.notifier.start()
        log.info(
            "painel iniciado",
            extra={
                "version": _version(),
                "datasource": state.health.view(set())["datasource"],
                "read_only": state.settings.read_only,
            },
        )
        yield
        await state.health.stop()
        if state.discovery is not None:
            await state.discovery.aclose()
        if state.sso is not None:
            await state.sso.client.aclose()
        await state.manager.shutdown()
        if state.notifier is not None:  # depois do manager: entrega os últimos avisos
            await state.notifier.stop()
        if metrics_server is not None:
            metrics_server.shutdown()
        state.telemetry.shutdown()
        state.audit.append("app.stopped", None, {})

    app = FastAPI(
        title="obsmap",
        lifespan=lifespan,
        docs_url=None,  # sem Swagger UI (carregaria assets externos)
        redoc_url=None,
        openapi_url=None,
    )
    app.state.mapa = state
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(HTTPSOnlyMiddleware)
    # último adicionado = primeiro a rodar: a telemetria mede inclusive as recusas de HTTPS
    app.add_middleware(TelemetryMiddleware, telemetry=state.telemetry)
    app.include_router(routes_auth.router)
    app.include_router(routes_invite.router)
    app.include_router(routes_api.router)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    return app


def _version() -> str:
    from obsmap import __version__

    return __version__
