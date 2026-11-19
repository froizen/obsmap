"""Fábrica da aplicação FastAPI."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from mapainfra.actions import load_catalog
from mapainfra.audit import AuditLog
from mapainfra.config import Settings, load_settings
from mapainfra.credentials import load_credentials
from mapainfra.db import Database
from mapainfra.executor.base import Runner
from mapainfra.executor.manager import ExecutionManager
from mapainfra.executor.ssh import HostKeyStore, SSHRunner
from mapainfra.executor.winrm import WinRMRunner
from mapainfra.inventory import load_inventory
from mapainfra.security.ratelimit import LoginLimiter
from mapainfra.security.sessions import SessionStore
from mapainfra.security.users import UserStore
from mapainfra.web import routes_api, routes_auth
from mapainfra.web.middleware import HTTPSOnlyMiddleware, SecurityHeadersMiddleware
from mapainfra.web.state import AppState

STATIC_DIR = Path(__file__).parent / "static"


def build_state(settings: Settings, runners: dict[str, Runner] | None = None) -> AppState:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    db = Database(settings.db_path)
    users = UserStore(db)
    audit = AuditLog(settings.audit_path, db)
    inventory = load_inventory(settings.inventory_path)
    catalog = load_catalog(settings.actions_path)
    credentials = load_credentials(settings.credentials_path)
    host_keys = HostKeyStore(db)
    if runners is None:
        runners = {"linux": SSHRunner(host_keys), "windows": WinRMRunner()}
    manager = ExecutionManager(
        db, audit, users, inventory, catalog, credentials, settings.limits, runners
    )
    return AppState(
        settings=settings,
        db=db,
        users=users,
        sessions=SessionStore(
            db, settings.session_idle_minutes * 60, settings.session_absolute_hours * 3600
        ),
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
    )


def create_app(settings: Settings | None = None, state: AppState | None = None) -> FastAPI:
    if state is None:
        state = build_state(settings or load_settings())

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        state.manager.mark_interrupted()
        state.sessions.purge_expired()
        state.audit.append("app.started", None, {"version": _version()})
        yield
        await state.manager.shutdown()
        state.audit.append("app.stopped", None, {})

    app = FastAPI(
        title="mapainfra",
        lifespan=lifespan,
        docs_url=None,  # sem Swagger UI (carregaria assets externos)
        redoc_url=None,
        openapi_url=None,
    )
    app.state.mapa = state
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(HTTPSOnlyMiddleware)  # último adicionado = primeiro a rodar
    app.include_router(routes_auth.router)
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
    from mapainfra import __version__

    return __version__
