"""Aceite de convite: a pessoa define a própria senha e cadastra o MFA, sem estar logada.

Sem sessão, a autorização é o próprio token (256 bits, uso único, prazo curto). Tentativas
com token ou código errado contam no rate limit persistente, por token e por IP.
"""

from __future__ import annotations

import hashlib
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, StringConstraints

from obsmap.security import passwords, totp
from obsmap.security.invites import Invite
from obsmap.web.deps import StateDep, client_ip
from obsmap.web.state import AppState

router = APIRouter(prefix="/api/invite", tags=["invite"])

INVALID = "convite inválido, expirado ou já usado; peça um novo ao admin"

Token = Annotated[str, StringConstraints(min_length=20, max_length=200)]


class CheckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: Token


class AcceptBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: Token
    password: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    code: Annotated[str, StringConstraints(max_length=10)] | None = None


def _limit_key(token: str) -> str:
    # chave por token (não por usuário): errar um convite não bloqueia o login da pessoa
    return "convite:" + hashlib.sha256(token.encode()).hexdigest()[:16]


def _valid(state: AppState, token: str, ip: str) -> Invite:
    key = _limit_key(token)
    if state.limiter.is_blocked(key, ip):
        raise HTTPException(429, "muitas tentativas; aguarde alguns minutos")
    invite = state.invites.get(token)
    if invite is None:
        state.limiter.record_failure(key, ip)
        state.audit.append("auth.invite_invalid", None, {"ip": ip})
        raise HTTPException(404, INVALID)
    return invite


@router.post("/check")
def check(body: CheckBody, request: Request, state: StateDep) -> dict[str, Any]:
    """O que o convite vai configurar. Para quem exige MFA, devolve o segredo TOTP."""
    invite = _valid(state, body.token, client_ip(request))
    user = state.users.get(invite.user_id)
    if user is None or user.disabled:
        raise HTTPException(404, INVALID)
    out: dict[str, Any] = {
        "username": user.username,
        "role": user.role.value,
        "mfa_required": user.role.requires_mfa,
        "expires_at": invite.expires_at,
        "min_password": passwords.MIN_PASSWORD_LENGTH,
    }
    if user.role.requires_mfa:
        secret = state.invites.totp_secret(invite)
        out["secret"] = secret
        out["uri"] = totp.provisioning_uri(secret, user.username)
    return out


@router.post("/accept")
def accept(body: AcceptBody, request: Request, state: StateDep) -> dict[str, Any]:
    ip = client_ip(request)
    invite = _valid(state, body.token, ip)
    user = state.users.get(invite.user_id)
    if user is None or user.disabled:
        raise HTTPException(404, INVALID)
    try:
        passwords.check_strength(body.password)
    except passwords.WeakPasswordError as exc:
        raise HTTPException(400, str(exc)) from None

    step = 0
    secret: str | None = None
    if user.role.requires_mfa:
        secret = state.invites.totp_secret(invite)
        verified = totp.verify(secret, body.code or "", 0)
        if verified is None:
            state.limiter.record_failure(_limit_key(body.token), ip)
            state.audit.append("auth.invite_totp_failed", user.username, {"ip": ip})
            raise HTTPException(400, "código do autenticador inválido; confira e tente de novo")
        step = verified

    # Uso único: só quem marca o convite como usado segue (corrida entre duas abas perde).
    if not state.invites.consume(invite):
        raise HTTPException(404, INVALID)
    state.users.set_password(user.id, body.password)
    if secret is not None:
        state.users.set_pending_totp(user.id, secret)
        state.users.enable_totp(user.id, step)
    state.sessions.revoke_all(user.id)
    state.audit.append("auth.invite_accepted", user.username, {"ip": ip, "mfa": secret is not None})
    return {"ok": True, "username": user.username}
