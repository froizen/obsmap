"""Atualização ao vivo por SSE (Server-Sent Events).

O navegador abre `/api/stream` e recebe:
  event: health   a saúde dos nós que o usuário pode ver (a cada consulta à fonte de dados)
  event: runs     aviso de que alguma execução mudou; o navegador relê /api/runs, que já
                  aplica a regra de quem vê o quê (a regra fica num lugar só)
  event: expired  a sessão deixou de valer (logout, revogação, expiração, conta desativada)

A saída de uma execução em andamento tem stream próprio, `/api/runs/{id}/live` (`live_stream`):
  event: output   pedaços novos [{target, stream, text}], juntados a cada `LIVE_BATCH_S`
  event: done     a execução terminou (ou a saída deixou de ser visível): o navegador relê
                  /api/runs/{id}, com o resultado gravado
Cada conexão manda a saída desde o começo: ao reconectar, o navegador limpa e recebe tudo.

Segurança:
  - a sessão é conferida de novo a cada evento e a cada batimento: revogar uma sessão
    encerra o stream em até `HEARTBEAT_S`, e não só na próxima requisição;
  - cada stream vive no máximo `MAX_AGE_S` e o navegador reconecta sozinho: mudança de
    permissão vale em minutos, sem depender de recarregar a página;
  - limite de streams por usuário e no total (cada um é uma conexão aberta).
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

from obsmap.executor.live import LiveReader
from obsmap.executor.manager import ExecError
from obsmap.security.users import Role, User
from obsmap.web.deps import Auth, session_matches_role
from obsmap.web.hub import Hub
from obsmap.web.state import AppState

HEARTBEAT_S = 15.0
MAX_AGE_S = 600.0
RETRY_MS = 3000
LIVE_BATCH_S = 0.3  # junta pedaços de saída: no máximo uns 3 eventos por segundo
LIVE_RECHECK_S = 5.0  # sessão e permissão conferidas de novo neste intervalo


def visible_nodes(state: AppState, user: User) -> set[str]:
    return {n.name for n in state.inventory.nodes if user.can_view_group(n.group)}


def health_view(state: AppState, user: User) -> dict[str, Any]:
    """Saúde dos nós e workloads visíveis, com "estou vendo" e manutenção de cada nó."""
    view = state.health.view(visible_nodes(state, user), can_view_group=user.can_view_group)
    return state.marks.decorate(view)


def current_auth(state: AppState, token: str | None) -> Auth | None:
    """Mesma regra de `require(Role.DISPLAY)` (a rota do stream), conferida no meio dele."""
    session = state.sessions.get(token)
    if session is None:
        return None
    user = state.users.get(session.user_id)
    if user is None or user.disabled or not session_matches_role(session, user):
        return None
    if user.role.requires_mfa and not session.mfa_ok:
        return None
    return Auth(session, user)


def sse(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


async def event_stream(
    state: AppState,
    hub: Hub,
    token: str | None,
    user_id: int,
    *,
    heartbeat_s: float = HEARTBEAT_S,
    max_age_s: float = MAX_AGE_S,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[str]:
    hub.opened(user_id)
    try:
        yield f"retry: {RETRY_MS}\n\n"
        started = clock()
        sent: dict[str, int] = {}
        idle = False
        while True:
            # a sessão é conferida antes de qualquer envio, inclusive do batimento
            # (sqlite é síncrono: fora do event loop, como nas rotas comuns)
            auth = await asyncio.to_thread(current_auth, state, token)
            if auth is None or auth.user.id != user_id:
                yield sse("expired", {})
                return
            versions = hub.snapshot()
            news = False
            if sent.get("health") != versions["health"]:
                yield sse("health", health_view(state, auth.user))
                news = True
            # a tela não vê execuções: nem o aviso de que mudaram
            show_runs = auth.user.role is not Role.DISPLAY
            if show_runs and "runs" in sent and sent["runs"] != versions["runs"]:
                yield sse("runs", {})
                news = True
            if idle and not news:
                yield ": ping\n\n"  # mantém a conexão viva em proxies com timeout de ociosidade
            sent = versions
            if clock() - started >= max_age_s:
                return  # o navegador reconecta sozinho (campo `retry`)
            idle = not await hub.wait(sent, heartbeat_s)
    finally:
        hub.closed(user_id)


async def live_stream(
    state: AppState,
    hub: Hub,
    token: str | None,
    user_id: int,
    run_id: str,
    *,
    heartbeat_s: float = HEARTBEAT_S,
    max_age_s: float = MAX_AGE_S,
    batch_s: float = LIVE_BATCH_S,
    recheck_s: float = LIVE_RECHECK_S,
    clock: Callable[[], float] = time.monotonic,
) -> AsyncIterator[str]:
    """Saída de uma execução enquanto ela roda. A rota já conferiu o acesso à saída."""
    hub.opened(user_id)
    try:
        yield f"retry: {RETRY_MS}\n\n"
        started = clock()
        checked = clock()
        reader: LiveReader | None = None
        while True:
            if clock() - checked >= recheck_s:
                checked = clock()
                auth = await asyncio.to_thread(current_auth, state, token)
                if auth is None or auth.user.id != user_id:
                    yield sse("expired", {})
                    return
                try:
                    view = await asyncio.to_thread(state.manager.get, auth.user, run_id)
                except ExecError:
                    view = None
                if view is None or not view["output_visible"]:
                    yield sse("done", {})  # perdeu acesso no meio: não recebe mais nada
                    return
            run = state.manager.live.get(run_id)
            if reader is None and run is not None:
                reader = LiveReader(run)
            # o fim é lido ANTES da saída: o que chegou junto com ele ainda sai neste envio
            finished = run is None or run.done
            pieces = reader.pending() if reader is not None else []
            if pieces:
                yield sse("output", pieces)
            if finished:
                yield sse("done", {})  # o resultado já está gravado
                return
            if clock() - started >= max_age_s:
                return  # o navegador reconecta sozinho e recebe tudo de novo
            assert run is not None and reader is not None
            if await run.wait(reader.seen, heartbeat_s):
                await asyncio.sleep(batch_s)
            elif not pieces:
                yield ": ping\n\n"
    finally:
        hub.closed(user_id)
