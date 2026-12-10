"""API do painel: inventário, ações, execuções, auditoria e administração."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from obsmap.discovery import MAX_SNIPPET, DiscoveryError
from obsmap.executor.manager import ExecError
from obsmap.health import workload_summary
from obsmap.inventory import Node
from obsmap.kubernetes import pod_details
from obsmap.marks import MAX_MAINTENANCE_H, MAX_NOTE, MIN_MAINTENANCE_MIN, MarkError
from obsmap.security.passwords import WeakPasswordError
from obsmap.security.sessions import COOKIE_NAME
from obsmap.security.users import Role, User, UserError
from obsmap.web.deps import Admin, Operator, Reader, StateDep, Viewer
from obsmap.web.state import AppState
from obsmap.web.stream import event_stream, health_view, live_stream, visible_nodes

router = APIRouter(prefix="/api", tags=["api"])

Name = Annotated[str, StringConstraints(min_length=1, max_length=64)]
Target = Annotated[str, StringConstraints(min_length=1, max_length=512)]


def _http(exc: ExecError) -> HTTPException:
    return HTTPException(exc.status, exc.message)


# --- inventário e ações ---------------------------------------------------------


@router.get("/inventory")
def inventory(state: StateDep, auth: Viewer) -> dict[str, Any]:
    user = auth.user
    groups = {
        name: g.model_dump()
        for name, g in state.inventory.groups.items()
        if user.can_view_group(name)
    }
    # `credential_ok` só diz se existe credencial no servidor (nunca qual nem onde): serve
    # para a interface avisar antes que a execução falhe.
    nodes = [
        {
            **n.public_view(),
            "links": state.inventory.links_for(n),
            "credential_ok": n.credential is not None
            and state.credentials.get(n.credential) is not None,
        }
        for n in state.inventory.nodes
        if n.group in groups
    ]
    if user.role is Role.DISPLAY:  # a TV não executa nada: não precisa saber de credencial
        for n in nodes:
            del n["credential_ok"]
    return {"groups": groups, "nodes": nodes}


@router.get("/actions")
def actions(state: StateDep, auth: Reader) -> list[dict[str, Any]]:
    """Só as ações que o usuário pode executar em algum grupo."""
    user = auth.user
    if user.role.level < Role.OPERATOR.level:
        return []
    return [a.public_view() for a in state.catalog.actions if user.has_action(a.id)]


@router.get("/health")
def health(state: StateDep, auth: Viewer) -> dict[str, Any]:
    """Saúde dos nós visíveis ao usuário, lida do cache (não consulta o Prometheus)."""
    return health_view(state, auth.user)


_K8S_PART = r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$"
K8sPart = Annotated[str, StringConstraints(pattern=_K8S_PART)]


@router.get("/k8s/{cluster}/{namespace}/{kind}/{name}")
def k8s_workload(
    cluster: K8sPart,
    namespace: K8sPart,
    kind: K8sPart,
    name: K8sPart,
    state: StateDep,
    auth: Reader,
) -> dict[str, Any]:
    """Pods e containers de um workload, do cache. Só leitura: nada é executado no cluster.

    O navegador manda só nomes; 404 tanto para o que não existe quanto para o que o
    usuário não pode ver (não revela se existe).
    """
    try:
        w, status, reasons = state.health.workload(f"{cluster}/{namespace}/{kind}/{name}")
    except KeyError:
        raise HTTPException(404, "workload não encontrado") from None
    if not auth.user.can_view_group(w.group):
        raise HTTPException(404, "workload não encontrado")
    return {**workload_summary(w, status, reasons), "cluster": w.cluster, "pods": pod_details(w)}


# --- descobertos, não gerenciados (admin) -------------------------------------------------


@router.get("/discovered")
async def discovered(state: StateDep, auth: Admin) -> dict[str, Any]:
    """Alvos do Prometheus fora do inventário. Só mostra: nada aqui vira alvo de ação."""
    if state.discovery is None:
        return {"enabled": False, "items": [], "total": 0, "truncated": False}
    return (await state.discovery.current()).to_dict()


class SnippetBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    instances: Annotated[
        list[Annotated[str, StringConstraints(min_length=1, max_length=200)]],
        Field(min_length=1, max_length=MAX_SNIPPET),
    ]


@router.post("/discovered/snippet")
async def discovered_snippet(body: SnippetBody, state: StateDep, auth: Admin) -> dict[str, Any]:
    """Trecho de YAML para promover ao inventário. O painel não escreve o inventário."""
    if state.discovery is None:
        raise HTTPException(404, "descoberta desligada")
    try:
        return await state.discovery.snippet(body.instances)
    except DiscoveryError as exc:
        raise HTTPException(exc.status, exc.message) from None


# --- estou vendo e manutenção ----------------------------------------------------------


def _node_for(state: AppState, user: User, name: str) -> Node:
    """Nó do inventário que o usuário enxerga; qualquer outra coisa é 404 (não revela se existe)."""
    node = state.inventory.get(name)
    if node is None or not user.can_view_group(node.group):
        raise HTTPException(404, "nó não encontrado")
    return node


class AckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=MAX_NOTE)


class MaintenanceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(min_length=1, max_length=MAX_NOTE)
    minutes: int = Field(ge=MIN_MAINTENANCE_MIN, le=MAX_MAINTENANCE_H * 60)


@router.post("/nodes/{name}/ack")
def ack_node(name: str, body: AckIn, state: StateDep, auth: Operator) -> dict[str, Any]:
    node = _node_for(state, auth.user, name)
    try:
        ack = state.marks.ack(node.name, auth.user.id, auth.user.username, body.note)
    except MarkError as e:
        raise HTTPException(422, str(e)) from e
    state.audit.append("node.ack", auth.user.username, {"node": node.name, "note": ack.note})
    state.hub.bump("health")
    return ack.to_dict()


@router.delete("/nodes/{name}/ack")
def release_node(name: str, state: StateDep, auth: Operator) -> dict[str, Any]:
    node = _node_for(state, auth.user, name)
    ack = state.marks.release(node.name)
    if ack is not None:
        state.audit.append(
            "node.ack_released", auth.user.username, {"node": node.name, "by": ack.username}
        )
        state.hub.bump("health")
    return {"released": ack is not None}


@router.post("/nodes/{name}/maintenance")
def start_maintenance(
    name: str, body: MaintenanceIn, state: StateDep, auth: Operator
) -> dict[str, Any]:
    node = _node_for(state, auth.user, name)
    try:
        m = state.marks.start_maintenance(
            node.name, auth.user.id, auth.user.username, body.reason, body.minutes
        )
    except MarkError as e:
        raise HTTPException(422, str(e)) from e
    state.audit.append(
        "node.maintenance_started",
        auth.user.username,
        {"node": node.name, "reason": m.reason, "until": m.until},
    )
    state.hub.bump("health")
    return m.to_dict()


@router.delete("/nodes/{name}/maintenance")
def end_maintenance(name: str, state: StateDep, auth: Operator) -> dict[str, Any]:
    node = _node_for(state, auth.user, name)
    m = state.marks.end_maintenance(node.name)
    if m is not None:
        state.audit.append(
            "node.maintenance_ended", auth.user.username, {"node": node.name, "by": m.username}
        )
        state.hub.bump("health")
    return {"ended": m is not None}


@router.get("/history")
async def history(state: StateDep, auth: Viewer) -> dict[str, Any]:
    """CPU dos últimos 15 min dos nós visíveis (gráfico do cartão), com cache de 1 min."""
    return await state.health.history(visible_nodes(state, auth.user))


@router.get("/stream")
def stream(request: Request, state: StateDep, auth: Viewer) -> StreamingResponse:
    """Mudanças ao vivo (SSE): saúde dos nós e aviso de execuções. Ver web/stream.py."""
    if not state.hub.can_open(auth.user.id):
        raise HTTPException(429, "muitas conexões ao vivo abertas")
    return StreamingResponse(
        event_stream(state, state.hub, request.cookies.get(COOKIE_NAME), auth.user.id),
        media_type="text/event-stream",
        # nginx não acumula a resposta (senão os eventos chegam em blocos)
        headers={"X-Accel-Buffering": "no"},
    )


# --- execuções --------------------------------------------------------------------


class RunBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Name
    # nó (nome) ou workload (cluster/namespace/tipo/nome); o servidor valida cada um
    targets: Annotated[list[Target], Field(min_length=1, max_length=100)]
    params: dict[Name, str | int] = Field(default_factory=dict)


@router.post("/runs", status_code=201)
async def create_run(body: RunBody, state: StateDep, auth: Operator) -> dict[str, Any]:
    try:
        return state.manager.submit(auth.user, body.action, body.targets, dict(body.params))
    except ExecError as exc:
        raise _http(exc) from None


@router.post("/runs/preview")
def preview_run(body: RunBody, state: StateDep, auth: Operator) -> dict[str, Any]:
    """Comando que `POST /runs` rodaria, montado no servidor (para mostrar antes de confirmar)."""
    try:
        return state.manager.preview(auth.user, body.action, body.targets, dict(body.params))
    except ExecError as exc:
        raise _http(exc) from None


@router.get("/runs")
def list_runs(
    state: StateDep,
    auth: Reader,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    before: float | None = None,
) -> list[dict[str, Any]]:
    return state.manager.list(auth.user, limit=limit, before=before)


@router.get("/runs/{run_id}")
def get_run(run_id: Name, state: StateDep, auth: Reader) -> dict[str, Any]:
    try:
        return state.manager.get(auth.user, run_id)
    except ExecError as exc:
        raise _http(exc) from None


@router.get("/runs/{run_id}/live")
def run_live(run_id: Name, request: Request, state: StateDep, auth: Reader) -> StreamingResponse:
    """Saída da execução enquanto ela roda (SSE). Ver `live_stream` em web/stream.py."""
    try:
        view = state.manager.get(auth.user, run_id)
    except ExecError as exc:
        raise _http(exc) from None
    if not view["output_visible"]:
        raise HTTPException(403, "a saída desta execução é só para quem pode executá-la")
    if not state.hub.can_open(auth.user.id):
        raise HTTPException(429, "muitas conexões ao vivo abertas")
    return StreamingResponse(
        live_stream(state, state.hub, request.cookies.get(COOKIE_NAME), auth.user.id, run_id),
        media_type="text/event-stream",
        headers={"X-Accel-Buffering": "no"},
    )


@router.post("/runs/{run_id}/{verb}")
async def run_verb(run_id: Name, verb: str, state: StateDep, auth: Operator) -> dict[str, Any]:
    handlers = {
        "approve": state.manager.approve,
        "reject": state.manager.reject,
        "cancel": state.manager.cancel,
    }
    handler = handlers.get(verb)
    if handler is None:
        raise HTTPException(404, "operação desconhecida")
    try:
        return handler(auth.user, run_id)
    except ExecError as exc:
        raise _http(exc) from None


# --- auditoria (admin) --------------------------------------------------------------


@router.get("/audit")
def audit(
    state: StateDep,
    auth: Admin,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    before: Annotated[int | None, Query(ge=0)] = None,
) -> dict[str, Any]:
    try:
        page = state.audit.page(before=before, limit=limit)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from None
    return {"records": page.records, "next": page.next_cursor}


# --- administração ------------------------------------------------------------------


def _user_view(u: User, state: AppState | None = None) -> dict[str, Any]:
    return {
        "id": u.id,
        "username": u.username,
        "role": u.role.value,
        "totp_enabled": u.totp_enabled,
        "disabled": u.disabled,
        "groups": sorted(u.groups),
        "actions": sorted(u.actions),
        "self_enroll": u.self_enroll,
        "sso": u.sso,
        "invite_until": state.invites.pending_until(u.id) if state else None,
    }


def _invite(state: AppState, user: User, admin: User) -> dict[str, Any]:
    """Novo convite: só por ele a pessoa (re)define senha e MFA. Derruba sessões abertas."""
    state.users.set_self_enroll(user.id, False)
    token, expires = state.invites.create(user.id, admin.username)
    state.audit.append(
        "admin.invite_created", admin.username, {"user": user.username, "expires_at": expires}
    )
    # O token vai no fragmento (#): o navegador não o envia ao servidor nem em Referer.
    url = f"{state.settings.public_url.rstrip('/')}/#convite={token}"
    return {"url": url, "expires_at": expires}


class NewUser(BaseModel):
    """Sem senha: a pessoa define a própria senha (e o MFA) pelo link de convite."""

    model_config = ConfigDict(extra="forbid")
    username: Name
    role: Role
    groups: list[Name] = Field(default_factory=list)
    actions: list[Name] = Field(default_factory=list)


class UserPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    disabled: bool | None = None
    groups: list[Name] | None = None
    actions: list[Name] | None = None


def _target_user(state: StateDep, user_id: int) -> User:
    user = state.users.get(user_id)
    if user is None:
        raise HTTPException(404, "usuário não encontrado")
    return user


@router.get("/admin/users")
def admin_users(state: StateDep, auth: Admin) -> list[dict[str, Any]]:
    return [_user_view(u, state) for u in state.users.list()]


@router.post("/admin/users", status_code=201)
def admin_create_user(body: NewUser, state: StateDep, auth: Admin) -> dict[str, Any]:
    if state.settings.local_login == "admin-only" and body.role not in (Role.ADMIN, Role.DISPLAY):
        raise HTTPException(
            400, "com OBSMAP_LOCAL_LOGIN=admin-only, conta local só para admin e tela (TV)"
        )
    try:
        user = state.users.create(
            body.username, None, body.role, body.groups, body.actions, self_enroll=False
        )
    except (UserError, WeakPasswordError) as exc:
        raise HTTPException(400, str(exc)) from None
    state.audit.append("admin.user_created", auth.user.username, {"user": _user_view(user)})
    invite = _invite(state, user, auth.user)
    return {**_user_view(user, state), "invite": invite}


@router.post("/admin/users/{user_id}/invite")
def admin_invite(user_id: int, state: StateDep, auth: Admin) -> dict[str, Any]:
    """Resetar acesso: invalida a senha e o MFA, derruba as sessões e gera um convite novo.
    Até o convite ser usado, a conta não entra (nem leitor, que não usa MFA)."""
    user = _target_user(state, user_id)
    if user.id == auth.user.id:
        raise HTTPException(400, "não é possível resetar o próprio acesso")
    if user.sso:
        # conta do SSO não tem senha nem convite: o reset só apaga o TOTP do painel, que é
        # cadastrado de novo no próximo login pelo provedor
        state.users.reset_totp(user.id)
        state.users.set_self_enroll(user.id, True)
        state.sessions.revoke_all(user.id)
        state.audit.append("admin.sso_mfa_reset", auth.user.username, {"user": user.username})
        return _user_view(_target_user(state, user.id), state)
    state.users.invalidate_password(user.id)
    state.users.reset_totp(user.id)
    state.sessions.revoke_all(user.id)
    invite = _invite(state, user, auth.user)
    return {**_user_view(_target_user(state, user.id), state), "invite": invite}


@router.patch("/admin/users/{user_id}")
def admin_update_user(
    user_id: int, body: UserPatch, state: StateDep, auth: Admin
) -> dict[str, Any]:
    user = _target_user(state, user_id)
    if user.id == auth.user.id and (body.disabled or (body.role and body.role is not Role.ADMIN)):
        raise HTTPException(400, "não é possível rebaixar ou desativar a si mesmo")
    if user.sso and (body.role is not None or body.groups is not None or body.actions is not None):
        # viriam desfeitos no próximo login: papel e permissões do SSO moram no sso.yaml
        raise HTTPException(409, "conta do SSO: papel e permissões vêm do sso.yaml")
    if body.role is not None:
        state.users.set_role(user.id, body.role)
    if body.disabled is not None:
        state.users.set_disabled(user.id, body.disabled)
    if body.groups is not None or body.actions is not None:
        state.users.set_grants(
            user.id,
            body.groups if body.groups is not None else sorted(user.groups),
            body.actions if body.actions is not None else sorted(user.actions),
        )
    # Mudança de papel ou desativação derruba as sessões ativas desse usuário.
    if body.role is not None or body.disabled:
        state.sessions.revoke_all(user.id)
    updated = _target_user(state, user.id)
    state.audit.append(
        "admin.user_updated",
        auth.user.username,
        {"user": user.username, "changes": body.model_dump(exclude_none=True, mode="json")},
    )
    return _user_view(updated, state)


@router.post("/admin/users/{user_id}/reset-totp")
def admin_reset_totp(user_id: int, state: StateDep, auth: Admin) -> dict[str, Any]:
    """Compatibilidade: igual a /invite (reset sem convite reabriria o cadastro por senha)."""
    state.audit.append(
        "admin.totp_reset", auth.user.username, {"user": _target_user(state, user_id).username}
    )
    return admin_invite(user_id, state, auth)


@router.post("/admin/users/{user_id}/revoke-sessions")
def admin_revoke_sessions(user_id: int, state: StateDep, auth: Admin) -> dict[str, int]:
    user = _target_user(state, user_id)
    n = state.sessions.revoke_all(user.id)
    state.audit.append(
        "admin.sessions_revoked", auth.user.username, {"user": user.username, "n": n}
    )
    return {"revoked": n}


@router.get("/admin/host-keys")
def admin_host_keys(state: StateDep, auth: Admin) -> list[dict[str, Any]]:
    return state.host_keys.list()


@router.delete("/admin/host-keys/{node}")
def admin_forget_host_key(node: Name, state: StateDep, auth: Admin) -> dict[str, bool]:
    if not state.host_keys.forget(node):
        raise HTTPException(404, "nenhuma chave registrada para esse nó")
    state.audit.append("admin.host_key_forgotten", auth.user.username, {"node": node})
    return {"ok": True}
