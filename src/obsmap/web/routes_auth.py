"""Login (senha ou SSO), MFA (TOTP) e logout."""

from __future__ import annotations

import html
import logging
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, ConfigDict, StringConstraints

from obsmap.security import totp
from obsmap.security.oidc import OidcError
from obsmap.security.sessions import COOKIE_NAME, DISPLAY, Session
from obsmap.security.sso_flow import MESSAGES, PENDING_TTL_S
from obsmap.security.users import Role, User
from obsmap.web.deps import AnySession, StateDep, client_ip
from obsmap.web.state import AppState

router = APIRouter(prefix="/api/auth", tags=["auth"])
log = logging.getLogger(__name__)

# Liga o retorno do provedor ao navegador que começou o login. Lax (e não Strict) porque o
# retorno é uma navegação vinda do site do provedor; o cookie de sessão continua Strict.
SSO_COOKIE = "__Host-obsmap_sso"

GENERIC_FAIL = "usuário ou senha inválidos"


class LoginBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Annotated[str, StringConstraints(min_length=1, max_length=64)]
    password: Annotated[str, StringConstraints(min_length=1, max_length=1024)]


class CodeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    code: Annotated[str, StringConstraints(min_length=6, max_length=10)]


def _set_cookie(response: Response, token: str, max_age: int | None = None) -> None:
    # Sem Max-Age: cookie de sessão do navegador. A validade real é controlada no servidor.
    # A tela (TV) recebe Max-Age para sobreviver a reinício do navegador da TV; mesmo assim
    # o servidor é quem decide (ociosidade, idade máxima, revogação).
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=max_age,
        httponly=True,
        secure=True,
        samesite="strict",
        path="/",
    )


def _password_allowed(state: AppState, user: User) -> bool:
    """Conta do SSO nunca entra com senha. Em admin-only, só admin e tela entram com senha."""
    if user.sso:
        return False
    if state.settings.local_login == "admin-only":
        return user.role in (Role.ADMIN, Role.DISPLAY)
    return True


def _session_view(state: AppState, user: User, session: Session) -> dict[str, Any]:
    if user.role.requires_mfa and not session.mfa_ok:
        # sem TOTP: conta criada/resetada pela interface só cadastra pelo link de convite
        next_step = "totp" if user.totp_enabled else ("enroll" if user.self_enroll else "invite")
    else:
        next_step = None
    return {
        "username": user.username,
        "role": user.role.value,
        "csrf": session.csrf_token,
        "mfa_ok": session.mfa_ok,
        "next": next_step,
        "read_only": state.settings.read_only,
    }


@router.post("/login")
def login(body: LoginBody, request: Request, response: Response, state: StateDep) -> dict[str, Any]:
    ip = client_ip(request)
    username = body.username.lower()
    if state.limiter.is_blocked(username, ip):
        suppressed = state.limiter.blocked_audit(ip)
        if suppressed is not None:
            state.audit.append("auth.login_blocked", username, {"ip": ip, "suppressed": suppressed})
        state.telemetry.logins.add(1, {"result": "blocked"})
        raise HTTPException(429, "muitas tentativas; aguarde alguns minutos")
    user = state.users.authenticate(username, body.password)
    if user is not None and not _password_allowed(state, user):
        user = None  # mesma resposta de senha errada: não revela que a conta existe
    if user is None:
        state.limiter.record_failure(username, ip)
        state.audit.append("auth.login_failed", username, {"ip": ip})
        state.telemetry.logins.add(1, {"result": "bad_password"})
        raise HTTPException(401, GENERIC_FAIL)

    old = request.cookies.get(COOKIE_NAME)
    if old:
        state.sessions.revoke(old)
    mfa_ok = not user.role.requires_mfa
    display = user.role is Role.DISPLAY
    token, session = state.sessions.create(
        user.id,
        ip,
        request.headers.get("user-agent", ""),
        mfa_ok=mfa_ok,
        kind=DISPLAY if display else "",
    )
    _set_cookie(response, token, state.sessions.limits(DISPLAY)[1] if display else None)
    if mfa_ok:
        state.telemetry.logins.add(1, {"result": "success"})
        state.limiter.clear_user(username)
        extra = {"display": True} if display else {}
        state.audit.append("auth.login", username, {"ip": ip, "mfa": False, **extra})
    else:
        state.audit.append("auth.password_ok", username, {"ip": ip})
    return _session_view(state, user, session)


def _verify_code(
    state: StateDep, auth: AnySession, ip: str, code: str, secret: str, last: int
) -> int:
    if state.limiter.is_blocked(auth.user.username, ip):
        raise HTTPException(429, "muitas tentativas; aguarde alguns minutos")
    step = totp.verify(secret, code, last)
    if step is None or not state.users.record_totp_step(auth.user.id, step):
        state.limiter.record_failure(auth.user.username, ip)
        state.audit.append("auth.totp_failed", auth.user.username, {"ip": ip})
        state.telemetry.logins.add(1, {"result": "bad_totp"})
        raise HTTPException(401, "código inválido")
    return step


def _complete_mfa(
    state: StateDep, auth: AnySession, request: Request, response: Response, event: str
) -> dict[str, Any]:
    token, session = state.sessions.mark_mfa_ok(auth.session)
    _set_cookie(response, token)
    state.limiter.clear_user(auth.user.username)
    state.audit.append(event, auth.user.username, {"ip": client_ip(request), "mfa": True})
    state.telemetry.logins.add(1, {"result": "success"})
    user = state.users.get(auth.user.id)
    assert user is not None
    return _session_view(state, user, session)


@router.post("/totp")
def totp_login(
    body: CodeBody, request: Request, response: Response, state: StateDep, auth: AnySession
) -> dict[str, Any]:
    secret, enabled, last = state.users.totp_state(auth.user.id)
    if auth.session.mfa_ok or not enabled or secret is None:
        raise HTTPException(409, "MFA não está pendente nesta sessão")
    _verify_code(state, auth, client_ip(request), body.code, secret, last)
    return _complete_mfa(state, auth, request, response, "auth.login")


@router.post("/totp/setup")
def totp_setup(state: StateDep, auth: AnySession) -> dict[str, str]:
    """Gera um segredo para cadastro. Só antes do primeiro cadastro (reset é via admin)."""
    _, enabled, _ = state.users.totp_state(auth.user.id)
    if enabled:
        raise HTTPException(409, "TOTP já cadastrado; peça reset a um admin")
    if not auth.user.self_enroll:
        raise HTTPException(403, "o MFA desta conta é cadastrado pelo link de convite")
    secret = totp.new_secret()
    state.users.set_pending_totp(auth.user.id, secret)
    return {"secret": secret, "uri": totp.provisioning_uri(secret, auth.user.username)}


@router.post("/totp/confirm")
def totp_confirm(
    body: CodeBody, request: Request, response: Response, state: StateDep, auth: AnySession
) -> dict[str, Any]:
    secret, enabled, last = state.users.totp_state(auth.user.id)
    if enabled or secret is None:
        raise HTTPException(409, "nenhum cadastro de TOTP pendente")
    if not auth.user.self_enroll:
        raise HTTPException(403, "o MFA desta conta é cadastrado pelo link de convite")
    step = _verify_code(state, auth, client_ip(request), body.code, secret, last)
    state.users.enable_totp(auth.user.id, step)
    return _complete_mfa(state, auth, request, response, "auth.totp_enrolled")


@router.get("/me")
def me(state: StateDep, auth: AnySession) -> dict[str, Any]:
    return _session_view(state, auth.user, auth.session)


@router.post("/logout")
def logout(
    request: Request, response: Response, state: StateDep, auth: AnySession
) -> dict[str, bool]:
    state.sessions.revoke_hash(auth.session.token_hash)
    response.delete_cookie(COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict")
    state.audit.append("auth.logout", auth.user.username, {"ip": client_ip(request)})
    return {"ok": True}


# --- SSO (OpenID Connect) ---------------------------------------------------------------


@router.get("/sso")
def sso_info(state: StateDep) -> dict[str, Any]:
    """Público: a tela de login decide se mostra o botão do SSO."""
    sso = state.settings.sso
    return {
        "enabled": state.sso is not None,
        "name": sso.name if state.sso is not None else None,
        "local_login": state.settings.local_login,
        "mfa": sso.mfa if state.sso is not None else None,
        "messages": MESSAGES if state.sso is not None else {},
    }


def _sso_key(ip: str) -> str:
    # o limitador conta por "usuário" e por IP; no SSO ainda não há usuário, então a chave
    # do usuário também é do IP (uma chave fixa bloquearia o SSO de todo mundo)
    return f"!sso:{ip}"


def _sso_denied(state: AppState, ip: str, code: str, detail: str, who: str | None = None) -> None:
    state.limiter.record_failure(_sso_key(ip), ip)
    state.audit.append("auth.sso_denied", who, {"ip": ip, "code": code, "detail": detail[:300]})
    state.telemetry.logins.add(1, {"result": f"sso_{code}"})
    log.warning("SSO recusado (%s): %s", code, detail)


@router.get("/sso/start")
async def sso_start(request: Request, state: StateDep) -> Response:
    if state.sso is None:
        raise HTTPException(404, "SSO não configurado")
    ip = client_ip(request)
    if state.limiter.is_blocked(_sso_key(ip), ip):
        return RedirectResponse("/?sso=muitas_tentativas", 303)
    try:
        url, binding = await state.sso.start(ip)
    except OidcError as exc:
        log.warning("SSO não iniciou (%s): %s", exc.code, exc.detail)
        return RedirectResponse(f"/?sso={exc.code}", 303)
    resp = RedirectResponse(url, 303)
    resp.headers["Cache-Control"] = "no-store"
    resp.set_cookie(
        SSO_COOKIE,
        binding,
        max_age=PENDING_TTL_S,
        httponly=True,
        secure=True,
        samesite="lax",
        path="/",
    )
    return resp


def _bounce(target: str) -> HTMLResponse:
    """Página que leva para o painel. Um redirect direto chegaria ao painel ainda como
    navegação vinda do provedor, e o cookie Strict da sessão não seria enviado nela."""
    url = html.escape(target, quote=True)
    body = (
        '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">'
        f'<meta http-equiv="refresh" content="0;url={url}"><title>obsmap</title></head>'
        f'<body><p><a href="{url}">Continuar para o painel</a></p></body></html>'
    )
    resp = HTMLResponse(body)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"  # a URL de retorno tem o código
    resp.delete_cookie(SSO_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return resp


@router.get("/sso/callback")
async def sso_callback(request: Request, state: StateDep) -> Response:
    if state.sso is None:
        raise HTTPException(404, "SSO não configurado")
    ip = client_ip(request)
    if state.limiter.is_blocked(_sso_key(ip), ip):
        return _bounce("/?sso=muitas_tentativas")
    q = request.query_params
    try:
        result = await state.sso.finish(
            q.get("state", "")[:200],
            q.get("code", "")[:4096],
            request.cookies.get(SSO_COOKIE),
            q.get("error"),
        )
    except OidcError as exc:
        _sso_denied(state, ip, exc.code, exc.detail)
        return _bounce(f"/?sso={exc.code}")

    user = result.user
    old = request.cookies.get(COOKIE_NAME)
    if old:
        state.sessions.revoke(old)
    token, _ = state.sessions.create(
        user.id, ip, request.headers.get("user-agent", ""), mfa_ok=result.mfa_ok
    )
    resp = _bounce("/")
    _set_cookie(resp, token)
    details: dict[str, Any] = {
        "ip": ip,
        "method": "oidc",
        "iss": result.issuer,
        "sub": result.subject,
        "role": user.role.value,
    }
    if result.created:
        details["created"] = True
    if result.mfa_ok:
        details["mfa"] = "idp" if user.role.requires_mfa else False
        state.audit.append("auth.login", user.username, details)
        state.telemetry.logins.add(1, {"result": "success"})
    else:
        state.audit.append("auth.sso_ok", user.username, details)  # falta o TOTP do painel
    return resp
