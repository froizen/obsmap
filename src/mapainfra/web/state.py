"""Objetos de aplicação compartilhados entre as rotas."""

from __future__ import annotations

from dataclasses import dataclass

from mapainfra.actions import Catalog
from mapainfra.audit import AuditLog
from mapainfra.config import Settings
from mapainfra.credentials import Credentials
from mapainfra.db import Database
from mapainfra.executor.manager import ExecutionManager
from mapainfra.executor.ssh import HostKeyStore
from mapainfra.health import HealthService
from mapainfra.inventory import Inventory
from mapainfra.security.ratelimit import LoginLimiter
from mapainfra.security.sessions import SessionStore
from mapainfra.security.users import UserStore
from mapainfra.telemetry import Telemetry


@dataclass
class AppState:
    settings: Settings
    db: Database
    users: UserStore
    sessions: SessionStore
    limiter: LoginLimiter
    audit: AuditLog
    inventory: Inventory
    catalog: Catalog
    credentials: Credentials
    host_keys: HostKeyStore
    manager: ExecutionManager
    health: HealthService
    telemetry: Telemetry
