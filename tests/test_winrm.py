"""Executor WinRM: saída ao vivo por ciclos de Receive, stderr CLIXML, limites e encerramento.

O protocolo do pywinrm é trocado por um falso que devolve a saída em pedaços, como o
Windows faz a cada Receive. Nenhum teste fala com uma máquina Windows de verdade.
"""

from __future__ import annotations

import asyncio
import threading
import time
from base64 import b64decode
from pathlib import Path
from typing import Any

import pytest
from winrm.exceptions import WinRMOperationTimeoutError, WinRMTransportError

from obsmap.credentials import WinRMCredential
from obsmap.executor import winrm as winrm_mod
from obsmap.executor.live import LiveOutput, LiveReader, current_sink
from obsmap.executor.winrm import ClixmlStderr, WinRMRunner, powershell_command
from obsmap.inventory import Node

NODE = Node(name="win-01", group="win", os="windows", address="win-01.interno", credential="c")

# Uma linha de erro do PowerShell, como sai no stderr com -encodedcommand
CLIXML_ERRO = (
    b"#< CLIXML\r\n"
    b'<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
    b'<S S="Error">servi\xc3\xa7o n\xc3\xa3o encontrado: spooler_x000D__x000A_</S>'
    b'<S S="Error">tente de novo &amp; confira o nome_x000D__x000A_</S>'
    b"</Objs>"
)

Step = tuple[bytes, bytes, int, bool] | Exception | float  # float: espera antes do próximo


class FakeProtocol:
    """Cada Receive consome um passo do roteiro; depois do roteiro, só timeouts de Receive."""

    def __init__(self, script: list[Step]) -> None:
        self.script = list(script)
        self.calls: list[str] = []
        self.command = ""
        self.closed = threading.Event()

    def open_shell(self) -> str:
        self.calls.append("open_shell")
        return "shell-1"

    def run_command(self, shell_id: str, command: str) -> str:
        self.calls.append("run_command")
        self.command = command
        return "cmd-1"

    def get_command_output_raw(
        self, shell_id: str, command_id: str
    ) -> tuple[bytes, bytes, int, bool]:
        self.calls.append("receive")
        while self.script:
            step = self.script.pop(0)
            if isinstance(step, float):
                time.sleep(step)
                continue
            if isinstance(step, Exception):
                raise step
            return step
        time.sleep(0.02)
        raise WinRMOperationTimeoutError()

    def cleanup_command(self, shell_id: str, command_id: str) -> None:
        self.calls.append("cleanup_command")

    def close_shell(self, shell_id: str) -> None:
        self.calls.append("close_shell")
        self.closed.set()


@pytest.fixture
def cred(tmp_path: Path) -> WinRMCredential:
    senha = tmp_path / "senha"
    senha.write_text("s3nha-do-servico\n", encoding="utf-8")
    return WinRMCredential(type="winrm", username="svc", password_file=senha)


def _runner(proto: FakeProtocol, seen: list[Any] | None = None) -> WinRMRunner:
    def open_protocol(node: Node, cred: WinRMCredential, password: str) -> FakeProtocol:
        if seen is not None:
            seen.append((node.name, cred.username, password))
        return proto

    return WinRMRunner(open_protocol)


async def _run_live(runner: WinRMRunner, cred: WinRMCredential, **kw: Any) -> tuple[Any, Any]:
    """Roda com um destino ao vivo, como o gerenciador faz; devolve (resultado, LiveRun)."""
    live = LiveOutput().start("run-1", ["win-01"])

    async def one() -> Any:
        current_sink.set(live.sink("win-01"))
        return await runner.run(
            NODE, cred, kw.get("command", "Get-Service"), kw.get("timeout", 10), kw.get("max", 4096)
        )

    r = await asyncio.create_task(one())
    await asyncio.sleep(0)  # entrega o que a thread agendou no loop
    return r, live


def _live_text(live: Any) -> dict[str, str]:
    return {f"{p['stream']}": p["text"] for p in LiveReader(live).pending()}


async def test_saida_chega_em_pedacos_ao_vivo_e_no_resultado(cred: WinRMCredential) -> None:
    proto = FakeProtocol(
        [
            (b"Status Name\r\n", b"", -1, False),
            WinRMOperationTimeoutError(),  # ciclo sem saída: segue pedindo
            (b"Running Spooler\r\n", b"", -1, False),
            (b"", b"", 0, True),
        ]
    )
    seen: list[Any] = []
    r, live = await _run_live(_runner(proto, seen), cred)
    assert r.status == "ok" and r.exit_code == 0
    assert r.stdout == "Status Name\r\nRunning Spooler\r\n"
    assert _live_text(live) == {"stdout": "Status Name\r\nRunning Spooler\r\n"}
    # o mesmo comando que o run_ps montaria; a senha só chega a quem abre o protocolo
    assert proto.command == powershell_command("Get-Service")
    encoded = proto.command.split()[-1]
    assert b64decode(encoded).decode("utf_16_le") == "Get-Service"
    assert seen == [("win-01", "svc", "s3nha-do-servico")]
    assert proto.calls[:2] == ["open_shell", "run_command"]
    assert proto.calls[-2:] == ["cleanup_command", "close_shell"]


async def test_pedacos_chegam_enquanto_o_comando_roda(cred: WinRMCredential) -> None:
    proto = FakeProtocol([(b"primeira\r\n", b"", -1, False), 0.4, (b"", b"", 0, True)])
    live = LiveOutput().start("run-1", ["win-01"])
    reader = LiveReader(live)

    async def one() -> Any:
        current_sink.set(live.sink("win-01"))
        return await _runner(proto).run(NODE, cred, "x", 10, 4096)

    task = asyncio.create_task(one())
    assert await live.wait(0, 2)
    assert reader.pending() == [{"target": "win-01", "stream": "stdout", "text": "primeira\r\n"}]
    assert not task.done()  # a primeira linha chegou antes do fim
    assert (await task).status == "ok"


async def test_stderr_clixml_vira_texto_mesmo_partido(cred: WinRMCredential) -> None:
    meio = 60  # corta no meio do primeiro elemento <S>
    proto = FakeProtocol(
        [
            (b"", CLIXML_ERRO[:5], -1, False),  # nem dá para saber ainda se é CLIXML
            (b"", CLIXML_ERRO[5:meio], -1, False),
            (b"", CLIXML_ERRO[meio:], -1, False),
            (b"", b"", 1, True),
        ]
    )
    r, live = await _run_live(_runner(proto), cred)
    esperado = "serviço não encontrado: spooler\r\ntente de novo & confira o nome\r\n"
    assert r.status == "failed" and r.exit_code == 1
    assert r.stderr == esperado.strip()
    assert _live_text(live) == {"stderr": esperado}


async def test_stderr_sem_clixml_passa_como_veio(cred: WinRMCredential) -> None:
    proto = FakeProtocol([(b"", b"erro simples\r\n", -1, False), (b"", b"", 2, True)])
    r, _ = await _run_live(_runner(proto), cred)
    assert r.status == "failed" and r.exit_code == 2 and r.stderr == "erro simples"


async def test_saida_alem_do_limite_interrompe_e_encerra(cred: WinRMCredential) -> None:
    proto = FakeProtocol([(b"a" * 30, b"", -1, False), (b"b" * 30, b"", -1, False)])
    r, live = await _run_live(_runner(proto), cred, max=40)
    assert r.status == "truncated" and r.truncated
    assert r.stdout == "a" * 30 + "b" * 10
    assert _live_text(live) == {"stdout": "a" * 30 + "b" * 10}
    assert proto.calls.count("receive") == 2
    assert proto.calls[-2:] == ["cleanup_command", "close_shell"]


async def test_prazo_encerra_o_comando_no_windows(cred: WinRMCredential) -> None:
    proto = FakeProtocol([(b"comecou\r\n", b"", -1, False)])  # depois só ciclos vazios
    started = time.monotonic()
    r, _ = await _run_live(_runner(proto), cred, timeout=1)
    assert r.status == "timeout" and r.stdout == "comecou\r\n"
    assert time.monotonic() - started < 3
    assert proto.calls[-2:] == ["cleanup_command", "close_shell"]


async def test_cancelar_encerra_o_comando_no_windows(cred: WinRMCredential) -> None:
    proto = FakeProtocol([(b"rodando\r\n", b"", -1, False)])  # roda até alguém parar
    task = asyncio.create_task(_runner(proto).run(NODE, cred, "x", 60, 4096))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # a thread percebe a parada no próximo ciclo e fecha o shell
    assert await asyncio.to_thread(proto.closed.wait, 2)
    assert proto.calls[-2:] == ["cleanup_command", "close_shell"]


async def test_erro_de_transporte_vira_erro_sem_senha(cred: WinRMCredential) -> None:
    proto = FakeProtocol([WinRMTransportError("https", 401, "Unauthorized")])
    r, _ = await _run_live(_runner(proto), cred)
    assert r.status == "error" and "WinRMTransportError" in (r.error or "")
    assert "s3nha" not in (r.error or "")
    assert proto.calls[-2:] == ["cleanup_command", "close_shell"]


async def test_falha_ao_abrir_o_shell_vira_erro(cred: WinRMCredential) -> None:
    def open_protocol(node: Node, cred: WinRMCredential, password: str) -> Any:
        raise ConnectionError("recusada")

    r = await WinRMRunner(open_protocol).run(NODE, cred, "x", 5, 1024)
    assert r.status == "error" and r.error == "ConnectionError: recusada"


async def test_sem_destino_ao_vivo_funciona_igual(cred: WinRMCredential) -> None:
    proto = FakeProtocol([(b"ok\r\n", b"", -1, False), (b"", b"", 0, True)])
    r = await _runner(proto).run(NODE, cred, "x", 5, 1024)
    assert r.status == "ok" and r.stdout == "ok\r\n"


def test_protocolo_real_usa_https_e_o_ciclo_curto(cred: WinRMCredential) -> None:
    proto: Any = winrm_mod._open_protocol(NODE, cred, "s3nha-do-servico")
    assert proto.transport.endpoint == "https://win-01.interno:5986/wsman"
    assert proto.operation_timeout_sec == winrm_mod.RECEIVE_WAIT_S
    assert proto.read_timeout_sec > proto.operation_timeout_sec
    assert proto.transport.server_cert_validation == "validate"


def test_clixml_pedaco_a_pedaco() -> None:
    dec = ClixmlStderr(max_pending=1 << 16)
    got = b"".join(dec.feed(CLIXML_ERRO[i : i + 7]) for i in range(0, len(CLIXML_ERRO), 7))
    got += dec.flush()
    assert got.decode() == "serviço não encontrado: spooler\r\ntente de novo & confira o nome\r\n"


def test_clixml_elemento_gigante_sem_fechar_e_marcado() -> None:
    dec = ClixmlStderr(max_pending=100)
    assert dec.feed(b'#< CLIXML\r\n<Objs><S S="Error">' + b"x" * 200) == b""
    assert dec.overflow


def test_clixml_progresso_nao_vira_texto() -> None:
    dec = ClixmlStderr(max_pending=1 << 16)
    progress = (
        b'#< CLIXML\r\n<Objs Version="1.1.0.1"><Obj S="progress" RefId="0"><TN RefId="0">'
        b"<T>System.Management.Automation.PSCustomObject</T></TN><MS>"
        b'<I64 N="SourceId">1</I64><PR N="Record"><AV>Preparando</AV></PR></MS></Obj></Objs>'
    )
    assert dec.feed(progress) + dec.flush() == b""


# Pelo gerenciador: um runbook num nó Windows, com a saída no buffer ao vivo -----------------


def _manager(tmp_path: Path, db: Any, proto: FakeProtocol) -> tuple[Any, Any]:
    from obsmap.actions import Catalog
    from obsmap.audit import AuditLog
    from obsmap.config import Limits
    from obsmap.credentials import Credentials
    from obsmap.executor.manager import ExecutionManager
    from obsmap.inventory import Inventory
    from obsmap.security.users import Role, UserStore

    senha = tmp_path / "senha-win"
    senha.write_text("s3nha-do-servico\n", encoding="utf-8")
    inventory = Inventory.model_validate(
        {
            "groups": {"win": {}},
            "nodes": [
                {
                    "name": "win-01",
                    "group": "win",
                    "os": "windows",
                    "address": "h",
                    "credential": "w",
                }
            ],
        }
    )
    catalog = Catalog.model_validate(
        {"actions": [{"id": "svc", "title": "s", "os": "windows", "command": "Get-Service"}]}
    )
    creds = Credentials.model_validate(
        {"credentials": {"w": {"type": "winrm", "username": "svc", "password_file": str(senha)}}}
    )
    users = UserStore(db)
    mgr = ExecutionManager(
        db,
        AuditLog(tmp_path / "audit.log", db),
        users,
        inventory,
        catalog,
        creds,
        Limits(),
        {"windows": _runner(proto)},
    )
    op = users.create("op", "senha-bem-comprida-1", Role.OPERATOR, ["win"], ["svc"])
    return mgr, op


async def _wait_live(live: Any, key: tuple[str, str], expected: bytes) -> None:
    for _ in range(100):
        if bytes(live.data.get(key, b"")) == expected:
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"saída ao vivo não chegou: {live.data!r}")


async def test_gerenciador_mostra_a_saida_do_windows_ao_vivo(tmp_path: Path, db: Any) -> None:
    proto = FakeProtocol([(b"Running Spooler\r\n", b"", -1, False), 0.3, (b"", b"", 0, True)])
    mgr, op = _manager(tmp_path, db, proto)
    run = mgr.submit(op, "svc", ["win-01"], {})
    live = mgr.live.get(run["id"])
    assert live is not None
    await _wait_live(live, ("win-01", "stdout"), b"Running Spooler\r\n")
    await mgr.wait(run["id"])
    final = mgr.get(op, run["id"])
    assert final["status"] == "succeeded"
    assert final["results"][0]["stdout"] == "Running Spooler\r\n"
    assert mgr.live.get(run["id"]) is None


async def test_gerenciador_cancela_e_o_shell_e_fechado(tmp_path: Path, db: Any) -> None:
    proto = FakeProtocol([(b"rodando\r\n", b"", -1, False)])  # não termina sozinho
    mgr, op = _manager(tmp_path, db, proto)
    run = mgr.submit(op, "svc", ["win-01"], {})
    live = mgr.live.get(run["id"])
    assert live is not None
    await _wait_live(live, ("win-01", "stdout"), b"rodando\r\n")
    mgr.cancel(op, run["id"])
    await mgr.wait(run["id"])
    assert mgr.get(op, run["id"])["status"] == "cancelled"
    assert await asyncio.to_thread(proto.closed.wait, 2)
    assert proto.calls[-2:] == ["cleanup_command", "close_shell"]
