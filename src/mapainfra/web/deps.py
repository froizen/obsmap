"""Dependências FastAPI: sessão, CSRF, papel mínimo."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, HTTPException, Request

from mapainfra.security.sessions import COOKIE_NAME, Session
from mapainfra.security.users import Role, User
from mapainfra.web.state import AppState

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_HEADER = "X-CSRF-Token"


def get_state(request: Request) -> AppState:
    state: AppState = request.app.state.mapa
    return state


StateDep = Annotated[AppState, Depends(get_state)]


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "desconhecido"


@dataclass(frozen=True)
class Auth:
    session: Session
    user: User


def _check_csrf(request: Request, session: Session) -> None:
    if request.method in SAFE_METHODS:
        return
    origin = request.headers.get("origin")
    if origin is not None and origin.rstrip("/") != str(request.base_url).rstrip("/"):
        raise HTTPException(403, "origem não permitida")
    token = request.headers.get(CSRF_HEADER, "")
    if not hmac.compare_digest(token, session.csrf_token):
        raise HTTPException(403, "token CSRF inválido")


def any_session(request: Request, state: StateDep) -> Auth:
    """Sessão válida, mesmo que o MFA ainda não tenha sido concluído."""
    session = state.sessions.get(request.cookies.get(COOKIE_NAME))
    if session is None:
        raise HTTPException(401, "não autenticado")
    user = state.users.get(session.user_id)
    if user is None or user.disabled:
        state.sessions.revoke_hash(session.token_hash)
        raise HTTPException(401, "não autenticado")
    _check_csrf(request, session)
    return Auth(session, user)


AnySession = Annotated[Auth, Depends(any_session)]


def require(min_role: Role) -> Callable[[Auth], Auth]:
    def dep(auth: AnySession) -> Auth:
        if auth.user.role.requires_mfa and not auth.session.mfa_ok:
            raise HTTPException(401, "MFA pendente")
        if auth.user.role.level < min_role.level:
            raise HTTPException(403, "papel insuficiente")
        return auth

    return dep


Reader = Annotated[Auth, Depends(require(Role.READER))]
Operator = Annotated[Auth, Depends(require(Role.OPERATOR))]
Admin = Annotated[Auth, Depends(require(Role.ADMIN))]
