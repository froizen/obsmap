"""Saída ao vivo: buffer em memória, leitores, stream SSE e a rota com permissão."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from obsmap.config import Settings
from obsmap.executor.live import LiveOutput, LiveReader, current_sink, emit
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState
from obsmap.web.stream import live_stream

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


def _parse(chunk: str) -> tuple[str, Any]:
    if chunk.startswith(":"):
        return "ping", None
    if chunk.startswith("retry:"):
        return "retry", None
    lines = dict(line.split(": ", 1) for line in chunk.strip().splitlines())
    return lines["event"], json.loads(lines["data"])


async def _next(gen: AsyncIterator[str]) -> tuple[str, Any]:
    return _parse(await asyncio.wait_for(anext(gen), 2.0))


# --- buffer e leitores ----------------------------------------------------------------


def test_leitor_recebe_so_o_novo_e_cada_um_tem_o_seu() -> None:
    live = LiveOutput()
    run = live.start("r1", ["web-01", "web-02"])
    out1, err2 = run.sink("web-01"), run.sink("web-02")
    a = LiveReader(run)
    out1("stdout", b"linha 1\n")
    err2("stderr", b"aviso\n")
    assert a.pending() == [
        {"target": "web-01", "stream": "stdout", "text": "linha 1\n"},
        {"target": "web-02", "stream": "stderr", "text": "aviso\n"},
    ]
    assert a.pending() == []
    out1("stdout", b"linha 2\n")
    assert a.pending() == [{"target": "web-01", "stream": "stdout", "text": "linha 2\n"}]
    b = LiveReader(run)  # quem chega depois recebe tudo desde o começo
    assert [p["text"] for p in b.pending()] == ["linha 1\nlinha 2\n", "aviso\n"]


def test_caractere_utf8_partido_entre_pedacos() -> None:
    run = LiveOutput().start("r1", ["web-01"])
    sink = run.sink("web-01")
    reader = LiveReader(run)
    raw = "ação".encode()
    sink("stdout", raw[:2])  # "a" + metade do "ç"
    assert reader.pending() == [{"target": "web-01", "stream": "stdout", "text": "a"}]
    sink("stdout", raw[2:])
    assert reader.pending() == [{"target": "web-01", "stream": "stdout", "text": "ção"}]


def test_emit_sem_destino_nao_faz_nada_e_destino_vale_so_na_tarefa() -> None:
    run = LiveOutput().start("r1", ["web-01"])

    async def com_destino() -> None:
        current_sink.set(run.sink("web-01"))
        emit("stdout", b"dentro\n")

    async def main() -> None:
        emit("stdout", b"fora\n")  # nenhum destino: ignorado
        await asyncio.create_task(com_destino())
        emit("stdout", b"fora de novo\n")  # o destino ficou na outra tarefa

    asyncio.run(main())
    assert bytes(run.data[("web-01", "stdout")]) == b"dentro\n"


def test_fim_descarta_o_buffer() -> None:
    live = LiveOutput()
    run = live.start("r1", ["web-01"])
    live.finish("r1")
    assert run.done and live.get("r1") is None and len(live) == 0


# --- stream ---------------------------------------------------------------------------


def _admin(state: AppState) -> tuple[str, int]:
    user = state.users.create("adm", SENHA, Role.ADMIN, groups=["*"], actions=["*"])
    token, _ = state.sessions.create(user.id, "127.0.0.1", "teste", mfa_ok=True)
    return token, user.id


def test_stream_manda_a_saida_e_o_fim(state: AppState) -> None:
    token, uid = _admin(state)

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        run = state.manager.live.start("r1", ["web-01"])
        sink = run.sink("web-01")
        sink("stdout", b"antes de abrir\n")
        gen = live_stream(state, state.hub, token, uid, "r1", batch_s=0, recheck_s=3600)
        assert (await _next(gen))[0] == "retry"
        event, data = await _next(gen)
        assert event == "output" and data[0]["text"] == "antes de abrir\n"
        sink("stderr", b"erro\n")
        event, data = await _next(gen)
        assert event == "output" and data == [
            {"target": "web-01", "stream": "stderr", "text": "erro\n"}
        ]
        # o que chegou junto com o fim ainda é entregue antes do "done"
        sink("stdout", b"ultima\n")
        state.manager.live.finish("r1")
        event, data = await _next(gen)
        assert event == "output" and data[0]["text"] == "ultima\n"
        assert (await _next(gen))[0] == "done"
        assert state.hub.open_streams == 1
        with pytest.raises(StopAsyncIteration):
            await anext(gen)
        assert state.hub.open_streams == 0

    asyncio.run(main())


def test_execucao_ja_terminada_manda_so_o_fim(state: AppState) -> None:
    token, uid = _admin(state)

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = live_stream(state, state.hub, token, uid, "nao-roda", recheck_s=3600)
        assert (await _next(gen))[0] == "retry"
        assert (await _next(gen))[0] == "done"

    asyncio.run(main())


def test_sessao_revogada_encerra_o_stream(state: AppState) -> None:
    token, uid = _admin(state)
    state.manager.live.start("r1", ["web-01"])
    state.sessions.revoke(token)

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = live_stream(state, state.hub, token, uid, "r1", recheck_s=0)
        assert (await _next(gen))[0] == "retry"
        assert (await _next(gen))[0] == "expired"

    asyncio.run(main())


def test_sem_acesso_a_execucao_nao_recebe_saida(state: AppState) -> None:
    # sessão válida, mas a execução não existe no banco para ele: nada da saída sai
    token, uid = _admin(state)
    run = state.manager.live.start("r1", ["web-01"])
    run.sink("web-01")("stdout", b"segredo\n")

    async def main() -> None:
        state.hub.bind(asyncio.get_running_loop())
        gen = live_stream(state, state.hub, token, uid, "r1", recheck_s=0)
        assert (await _next(gen))[0] == "retry"
        assert (await _next(gen)) == ("done", {})

    asyncio.run(main())


# --- rota -----------------------------------------------------------------------------


def _run_de_admin(state: AppState) -> str:
    admin = state.users.create("adm2", SENHA, Role.ADMIN, groups=["*"], actions=["*"])

    async def main() -> str:
        run = state.manager.submit(admin, "uptime", ["web-01"], {})
        await state.manager.wait(run["id"])
        return str(run["id"])

    return asyncio.run(main())


def test_rota_leitor_nao_ve_a_saida(state: AppState) -> None:
    run_id = _run_de_admin(state)
    state.users.create("leitor", SENHA, Role.READER, groups=["*"])
    with TestClient(create_app(state=state), base_url="https://testserver") as c:
        assert c.get(f"/api/runs/{run_id}/live").status_code == 401
        r = c.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
        assert r.status_code == 200
        assert c.get(f"/api/runs/{run_id}").json()["output_visible"] is False
        assert c.get(f"/api/runs/{run_id}/live").status_code == 403
        assert c.get("/api/runs/nao-existe/live").status_code == 404
