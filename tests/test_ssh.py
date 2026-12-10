"""Testes do executor SSH contra um servidor asyncssh real, em processo, em 127.0.0.1."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import asyncssh
import pytest

from obsmap.credentials import SSHKeyCredential
from obsmap.db import Database
from obsmap.executor.ssh import HostKeyStore, SSHRunner
from obsmap.inventory import Node


class _Server(asyncssh.SSHServer):
    auth_attempts = 0

    def __init__(self, client_pub: asyncssh.SSHKey) -> None:
        self.client_pub = client_pub

    def begin_auth(self, username: str) -> bool:
        _Server.auth_attempts += 1
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        return key == self.client_pub


async def _handle(process: asyncssh.SSHServerProcess[Any]) -> None:
    cmd = process.command or ""
    if cmd == "spam":
        process.stdout.write("x" * 100_000)
    elif cmd.startswith("fail"):
        process.stderr.write("deu ruim\n")
        process.exit(3)
        return
    else:
        process.stdout.write(f"ok: {cmd}\n")
    process.exit(0)


@pytest.fixture
def client_key(tmp_path: Path) -> tuple[asyncssh.SSHKey, Path]:
    key = asyncssh.generate_private_key("ssh-ed25519")
    path = tmp_path / "id"
    key.write_private_key(path)
    return key, path


async def _start(client_key: asyncssh.SSHKey, host_key: asyncssh.SSHKey) -> asyncssh.SSHAcceptor:
    pub = client_key.convert_to_public()
    return await asyncssh.create_server(
        lambda: _Server(pub),
        "127.0.0.1",
        0,
        server_host_keys=[host_key],
        gss_host=None,
        process_factory=_handle,
    )


@pytest.fixture
async def server(
    client_key: tuple[asyncssh.SSHKey, Path],
) -> AsyncIterator[tuple[asyncssh.SSHAcceptor, int]]:
    srv = await _start(client_key[0], asyncssh.generate_private_key("ssh-ed25519"))
    port = srv.sockets[0].getsockname()[1]
    yield srv, port
    srv.close()
    await srv.wait_closed()


def _node(port: int) -> Node:
    return Node(
        name="lab-01", group="lab", os="linux", address="127.0.0.1", port=port, credential="k"
    )


def _cred(path: Path) -> SSHKeyCredential:
    return SSHKeyCredential(type="ssh_key", username="obsmap", key_file=path)


async def test_executa_e_registra_chave_tofu(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path], server: tuple[Any, int]
) -> None:
    store = HostKeyStore(db)
    runner = SSHRunner(store)
    r = await runner.run(_node(server[1]), _cred(client_key[1]), "uptime", 10, 1024)
    assert r.status == "ok", r.error
    assert r.exit_code == 0 and r.stdout == "ok: uptime\n"
    assert store.get("lab-01") is not None
    # segunda vez, mesma chave: continua ok
    r2 = await runner.run(_node(server[1]), _cred(client_key[1]), "uptime", 10, 1024)
    assert r2.status == "ok"


async def test_exit_code_e_stderr(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path], server: tuple[Any, int]
) -> None:
    r = await SSHRunner(HostKeyStore(db)).run(
        _node(server[1]), _cred(client_key[1]), "fail", 10, 1024
    )
    assert r.status == "failed" and r.exit_code == 3 and r.stderr == "deu ruim\n"


async def test_saida_limitada(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path], server: tuple[Any, int]
) -> None:
    r = await SSHRunner(HostKeyStore(db)).run(
        _node(server[1]), _cred(client_key[1]), "spam", 10, 1000
    )
    assert r.status == "truncated" and r.truncated
    assert len(r.stdout) == 1000


async def test_chave_trocada_recusa_antes_de_autenticar(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path], server: tuple[Any, int]
) -> None:
    store = HostKeyStore(db)
    runner = SSHRunner(store)
    ok = await runner.run(_node(server[1]), _cred(client_key[1]), "uptime", 10, 1024)
    assert ok.status == "ok"
    pinned = store.get("lab-01")

    # "atacante": outro servidor, outra chave de host, mesmo nome de nó
    impostor = await _start(client_key[0], asyncssh.generate_private_key("ssh-ed25519"))
    port = impostor.sockets[0].getsockname()[1]
    try:
        _Server.auth_attempts = 0
        r = await runner.run(_node(port), _cred(client_key[1]), "uptime", 10, 1024)
    finally:
        impostor.close()
        await impostor.wait_closed()
    assert r.status == "refused"
    assert "nenhuma credencial" in (r.error or "")
    assert _Server.auth_attempts == 0  # nem chegou na fase de autenticação
    assert store.get("lab-01") == pinned


async def test_esquecer_chave_permite_novo_registro(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path], server: tuple[Any, int]
) -> None:
    store = HostKeyStore(db)
    store.db.execute(
        "INSERT INTO host_keys VALUES ('lab-01', 'ssh-ed25519 AAAAoutra', 'SHA256:x', 0)"
    )
    runner = SSHRunner(store)
    r = await runner.run(_node(server[1]), _cred(client_key[1]), "uptime", 10, 1024)
    assert r.status == "refused"
    assert store.forget("lab-01")
    r = await runner.run(_node(server[1]), _cred(client_key[1]), "uptime", 10, 1024)
    assert r.status == "ok"


async def test_porta_fechada_vira_erro(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path]
) -> None:
    r = await SSHRunner(HostKeyStore(db)).run(_node(1), _cred(client_key[1]), "uptime", 5, 1024)
    assert r.status in {"error", "timeout"}


async def test_saida_ao_vivo_por_stream_e_com_o_mesmo_teto(
    db: Database, client_key: tuple[asyncssh.SSHKey, Path], server: tuple[Any, int]
) -> None:
    from obsmap.executor.live import LiveOutput, current_sink

    runner = SSHRunner(HostKeyStore(db))
    run = LiveOutput().start("r1", ["lab-01"])
    current_sink.set(run.sink("lab-01"))
    r = await runner.run(_node(server[1]), _cred(client_key[1]), "fail", 10, 1024)
    assert r.status == "failed"
    assert bytes(run.data[("lab-01", "stderr")]) == b"deu ruim\n"
    r = await runner.run(_node(server[1]), _cred(client_key[1]), "spam", 10, 1000)
    assert r.status == "truncated"
    assert bytes(run.data[("lab-01", "stdout")]) == b"x" * 1000  # nem um byte além do teto
