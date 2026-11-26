"""Stream ao vivo (SSE): eventos, permissão por grupo, sessão revogada, limites."""

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from obsmap.config import Settings
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.hub import Hub
from obsmap.web.state import AppState
from obsmap.web.stream import event_stream

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
    )
    st = build_state(settings, runners={})
    yield st
    st.db.close()


def _session(state: AppState, name: str, role: Role, mfa_ok: bool = True, **kw: Any) -> str:
    user = state.users.create(name, SENHA, role, **kw)
    token, _ = state.sessions.create(user.id, "127.0.0.1", "teste", mfa_ok=mfa_ok)
    return token


def _parse(chunk: str) -> tuple[str, Any]:
    if chunk.startswith(":"):
        return "ping", None
    if chunk.startswith("retry:"):
        return "retry", None
    lines = dict(line.split(": ", 1) for line in chunk.strip().splitlines())
    return lines["event"], json.loads(lines["data"])


async def _next(gen: AsyncIterator[str]) -> tuple[str, Any]:
    return _parse(await asyncio.wait_for(anext(gen), 2.0))


def _user_id(state: AppState, name: str) -> int:
    user = state.users.get_by_username(name)
    assert user is not None
    return user.id


def test_saude_so_dos_grupos_visiveis(state: AppState) -> None:
    token = _session(state, "leitor", Role.READER, groups=["web"])

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(state, state.hub, token, _user_id(state, "leitor"))
        assert (await _next(gen))[0] == "retry"
        event, data = await _next(gen)
        assert event == "health"
        web = {n.name for n in state.inventory.nodes if n.group == "web"}
        assert set(data["nodes"]) == web and web
        await gen.aclose()

    asyncio.run(main())


def test_nova_consulta_de_saude_gera_evento(state: AppState) -> None:
    token = _session(state, "leitor", Role.READER, groups=["*"])

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(state, state.hub, token, _user_id(state, "leitor"))
        await _next(gen)
        await _next(gen)
        await state.health.refresh()  # sem fonte de dados: só avisa os ouvintes
        for listener in state.health.listeners:
            listener()
        assert (await _next(gen))[0] == "health"
        await gen.aclose()

    asyncio.run(main())


def test_execucao_mudou_avisa_so_eventos_run(state: AppState) -> None:
    token = _session(state, "leitor", Role.READER, groups=["*"])

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(state, state.hub, token, _user_id(state, "leitor"), heartbeat_s=0.05)
        await _next(gen)
        await _next(gen)
        state.hub.on_audit({"event": "auth.login"})
        assert (await _next(gen))[0] == "ping"  # login não é mudança de execução
        state.audit.append("run.requested", "alguem", {"run": "x"})  # via ouvinte da auditoria
        assert (await _next(gen)) == ("runs", {})
        await gen.aclose()

    asyncio.run(main())


@pytest.mark.parametrize("como", ["revogada", "desativada", "logout"])
def test_sessao_invalida_encerra_o_stream(state: AppState, como: str) -> None:
    token = _session(state, "leitor", Role.READER, groups=["*"])
    uid = _user_id(state, "leitor")

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(state, state.hub, token, uid, heartbeat_s=0.05)
        await _next(gen)
        await _next(gen)
        if como == "revogada":
            state.sessions.revoke_all(uid)
        elif como == "desativada":
            state.users.set_disabled(uid, True)
        else:
            state.sessions.revoke(token)
        assert (await _next(gen))[0] == "expired"
        with pytest.raises(StopAsyncIteration):
            await anext(gen)

    asyncio.run(main())
    assert state.hub.open_streams == 0


def test_operador_sem_mfa_concluido_nao_recebe_nada(state: AppState) -> None:
    token = _session(state, "op", Role.OPERATOR, mfa_ok=False, groups=["*"])

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(state, state.hub, token, _user_id(state, "op"))
        await _next(gen)
        assert (await _next(gen))[0] == "expired"

    asyncio.run(main())


def test_stream_tem_vida_maxima(state: AppState) -> None:
    token = _session(state, "leitor", Role.READER, groups=["*"])
    agora = [0.0]

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = event_stream(
            state,
            state.hub,
            token,
            _user_id(state, "leitor"),
            heartbeat_s=0.05,
            max_age_s=60,
            clock=lambda: agora[0],
        )
        await _next(gen)
        await _next(gen)
        assert state.hub.open_streams == 1
        agora[0] = 61
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(anext(gen), 2)

    asyncio.run(main())
    assert state.hub.open_streams == 0  # o contador libera ao terminar


def test_hub_aceita_aviso_de_outra_thread() -> None:
    hub = Hub()

    async def main() -> None:
        hub.bind(asyncio.get_running_loop())
        seen = hub.snapshot()
        t = threading.Thread(target=hub.bump, args=("runs",))
        t.start()
        assert await hub.wait(seen, 2)
        t.join()
        assert hub.versions["runs"] == 1

    asyncio.run(main())


def test_hub_limites_de_conexao() -> None:
    hub = Hub(max_streams=3, max_per_user=2)
    hub.opened(1)
    hub.opened(1)
    assert not hub.can_open(1) and hub.can_open(2)
    hub.opened(2)
    assert not hub.can_open(3)  # teto global
    hub.closed(1)
    assert hub.can_open(1) and hub.open_streams == 2


def test_rota_exige_sessao_e_aplica_limite(state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["*"])
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        assert c.get("/api/stream").status_code == 401
        r = c.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
        assert r.status_code == 200
        state.hub.max_per_user = 0
        r = c.get("/api/stream")
        assert r.status_code == 429
