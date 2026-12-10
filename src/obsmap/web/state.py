"""Objetos de aplicação compartilhados entre as rotas."""

from __future__ import annotations

from dataclasses import dataclass, field

from obsmap.actions import Catalog
from obsmap.audit import AuditLog
from obsmap.config import Settings
from obsmap.credentials import Credentials
from obsmap.db import Database
from obsmap.discovery import DiscoveryService
from obsmap.executor.manager import ExecutionManager
from obsmap.executor.ssh import HostKeyStore
from obsmap.health import HealthService
from obsmap.inventory import Inventory
from obsmap.marks import MarkStore
from obsmap.notify import Notifier
from obsmap.security.invites import InviteStore
from obsmap.security.ratelimit import LoginLimiter
from obsmap.security.sessions import SessionStore
from obsmap.security.sso_flow import SsoService
from obsmap.security.users import UserStore
from obsmap.telemetry import Telemetry
from obsmap.web.hub import Hub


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
    invites: InviteStore
    marks: MarkStore
    notifier: Notifier | None = None
    discovery: DiscoveryService | None = None  # desligada ou sem Prometheus: None
    sso: SsoService | None = None  # SSO (OIDC) desligado: None
    hub: Hub = field(default_factory=Hub)
