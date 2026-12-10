"""Execução via WinRM (pywinrm), sempre sobre HTTPS, com a saída ao vivo.

O `Session.run_ps` do pywinrm só devolve a saída no fim. Aqui o protocolo é usado passo a
passo: abre o shell, inicia o PowerShell e pede a saída em ciclos (Receive). Cada ciclo
devolve o que saiu desde o anterior, ou volta vazio depois de `RECEIVE_WAIT_S` sem saída;
cada pedaço vai para quem acompanha ao vivo (executor/live.py), como no SSH.

pywinrm é síncrono: o laço roda numa thread. Entre um ciclo e outro a thread confere o prazo
e o pedido de parada (cancelamento, limite de saída); ao parar, manda o sinal de encerrar
para o comando e fecha o shell no Windows, em vez de deixar o comando rodando até o fim.
"""

from __future__ import annotations

import asyncio
import contextlib
import html
import logging
import re
import threading
import time
from base64 import b64encode
from collections.abc import Callable
from typing import Any, Protocol

from obsmap.credentials import SSHKeyCredential, WinRMCredential
from obsmap.executor.base import CREDENTIAL_UNREADABLE, CappedBuffer, TargetResult
from obsmap.executor.live import OutputSink, current_sink
from obsmap.inventory import Node

log = logging.getLogger("obsmap.winrm")

# Quanto o Windows segura um Receive sem saída antes de responder vazio. É também o maior
# atraso para a thread perceber o prazo ou um cancelamento.
RECEIVE_WAIT_S = 5


class WinRMProtocol(Protocol):
    """O pedaço de `winrm.protocol.Protocol` que o executor usa (os testes trocam por um falso)."""

    def open_shell(self) -> str: ...
    def run_command(self, shell_id: str, command: str) -> str: ...
    def get_command_output_raw(
        self, shell_id: str, command_id: str
    ) -> tuple[bytes, bytes, int, bool]: ...
    def cleanup_command(self, shell_id: str, command_id: str) -> None: ...
    def close_shell(self, shell_id: str) -> None: ...


def _open_protocol(node: Node, cred: WinRMCredential, password: str) -> WinRMProtocol:
    from winrm.protocol import Protocol as _Protocol  # import tardio: só quem usa Windows paga

    proto: WinRMProtocol = _Protocol(
        f"https://{node.address}:{node.effective_port}/wsman",
        transport=cred.transport,
        username=cred.username,
        password=password,
        server_cert_validation="validate" if cred.verify_tls else "ignore",
        ca_trust_path=str(cred.ca_file) if cred.ca_file else "legacy_requests",
        operation_timeout_sec=RECEIVE_WAIT_S,
        read_timeout_sec=RECEIVE_WAIT_S + 25,
    )
    return proto


def _is_receive_timeout(exc: Exception) -> bool:
    # WinRMOperationTimeoutError: o Receive esperou RECEIVE_WAIT_S e não houve saída
    return type(exc).__name__ == "WinRMOperationTimeoutError"


def powershell_command(script: str) -> str:
    """Mesma linha que o `run_ps` do pywinrm monta: o script em UTF-16LE, em base64."""
    return "powershell -encodedcommand " + b64encode(script.encode("utf_16_le")).decode("ascii")


_CLIXML = b"#< CLIXML"
# sem parser XML: o texto vem da máquina remota; só se extrai o conteúdo de cada <S S="...">
_CLIXML_ITEM = re.compile(rb"<S S=\"[^\"]*\">(.*?)</S>", re.DOTALL)
_CLIXML_ESCAPE = re.compile(r"_x([0-9A-Fa-f]{4})_")


class ClixmlStderr:
    """Converte o stderr do PowerShell (CLIXML) em texto, pedaço a pedaço.

    Com `-encodedcommand`, o PowerShell escreve os erros como `#< CLIXML` seguido de XML; cada
    `<S S="Error">...</S>` é uma linha de erro, com quebras escritas como `_x000D__x000A_`.
    Um pedaço pode cortar um elemento ao meio: o resto fica guardado até o próximo. Se o
    stderr não começar com `#< CLIXML`, passa como veio.
    """

    def __init__(self, max_pending: int) -> None:
        self.max_pending = max_pending
        self._pending = b""
        self._mode: str | None = None  # None (ainda não sabe), "clixml" ou "raw"
        self.overflow = False  # um elemento passou de max_pending sem fechar

    def feed(self, data: bytes) -> bytes:
        if self._mode == "raw":
            return data
        self._pending += data
        if self._mode is None:
            head = self._pending.lstrip()
            if len(head) < len(_CLIXML) and _CLIXML.startswith(head):
                return b""  # ainda não dá para saber
            if not head.startswith(_CLIXML):
                self._mode = "raw"
                raw, self._pending = self._pending, b""
                return raw
            self._mode = "clixml"
        out = bytearray()
        end = 0
        for m in _CLIXML_ITEM.finditer(self._pending):
            out += self._text(m.group(1))
            end = m.end()
        self._pending = self._pending[end:]
        if len(self._pending) > self.max_pending:
            self.overflow = True
            self._pending = b""
        return bytes(out)

    def flush(self) -> bytes:
        """No fim: o que não deu para decidir ou converter sai como veio."""
        if self._mode == "clixml":
            return b""  # sobra de CLIXML (cabeçalho, <Objs>, progresso) não é texto de erro
        out, self._pending = self._pending, b""
        return out

    @staticmethod
    def _text(inner: bytes) -> bytes:
        text = html.unescape(inner.decode("utf-8", errors="replace"))
        text = _CLIXML_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), text)
        return text.encode("utf-8")


class _Stop(Exception):
    def __init__(self, reason: str) -> None:
        self.reason = reason


def _stream_blocking(
    open_protocol: Callable[[], WinRMProtocol],
    command: str,
    deadline: float,
    stop: threading.Event,
    out: CappedBuffer,
    err: CappedBuffer,
    stderr_text: ClixmlStderr,
) -> tuple[str, int | None]:
    """Roda na thread. Devolve (motivo, código): motivo é "done", "timeout", "truncated" ou
    "cancelled"; o código de saída só vem em "done"."""
    proto = open_protocol()
    shell_id = proto.open_shell()
    command_id: str | None = None
    try:
        command_id = proto.run_command(shell_id, command)
        while True:
            if stop.is_set():
                raise _Stop("cancelled")
            if time.monotonic() >= deadline:
                raise _Stop("timeout")
            try:
                raw_out, raw_err, code, done = proto.get_command_output_raw(shell_id, command_id)
            except Exception as exc:
                if _is_receive_timeout(exc):
                    continue  # sem saída neste ciclo: confere prazo e parada de novo
                raise
            ok = out.add(raw_out) if raw_out else True
            if raw_err:
                ok = err.add(stderr_text.feed(raw_err)) and ok
                if stderr_text.overflow:
                    err.truncated = ok = False
            if not ok:
                raise _Stop("truncated")
            if done:
                if tail := stderr_text.flush():
                    err.add(tail)
                return "done", code
    except _Stop as stop_reason:
        return stop_reason.reason, None
    finally:
        # Encerra o comando (se ainda roda) e o shell no Windows. Falha aqui não muda o
        # resultado: o Windows descarta o shell sozinho quando ele fica ocioso.
        if command_id is not None:
            with contextlib.suppress(Exception):
                proto.cleanup_command(shell_id, command_id)
        with contextlib.suppress(Exception):
            proto.close_shell(shell_id)


class WinRMRunner:
    def __init__(
        self,
        open_protocol: Callable[[Node, WinRMCredential, str], WinRMProtocol] = _open_protocol,
    ) -> None:
        self._open_protocol = open_protocol

    async def run(
        self,
        node: Node,
        credential: SSHKeyCredential | WinRMCredential,
        command: str,
        timeout_s: int,
        max_output: int,
    ) -> TargetResult:
        started = time.monotonic()

        def result(**kw: Any) -> TargetResult:
            return TargetResult(
                node=node.name, duration_ms=int((time.monotonic() - started) * 1000), **kw
            )

        if not isinstance(credential, WinRMCredential):
            return result(status="error", error="credencial do nó não é do tipo winrm")
        # Lida aqui (e não na thread): erro de arquivo não se confunde com erro de rede, que
        # no requests também é OSError. O detalhe (com caminho) fica só no log do servidor.
        try:
            password = credential.read_password()
        except OSError as exc:
            log.warning(
                "credencial WinRM ilegível",
                extra={"node": node.name, "error": f"{type(exc).__name__}: {exc}"},
            )
            return result(status="error", error=CREDENTIAL_UNREADABLE)

        # A thread não mexe no buffer ao vivo (que acorda quem espera no loop do asyncio):
        # cada pedaço aceito é entregue ao loop.
        loop = asyncio.get_running_loop()
        sink: OutputSink | None = current_sink.get()

        def to_live(stream: str) -> Callable[[bytes], None] | None:
            if sink is None:
                return None

            def deliver(data: bytes) -> None:
                loop.call_soon_threadsafe(sink, stream, data)

            return deliver

        out = CappedBuffer(max_output, to_live("stdout"))
        err = CappedBuffer(max_output, to_live("stderr"))
        stderr_text = ClixmlStderr(max_pending=max_output * 4)
        stop = threading.Event()

        def open_protocol() -> WinRMProtocol:
            return self._open_protocol(node, credential, password)

        try:
            # folga para o último Receive (até RECEIVE_WAIT_S) e o encerramento do shell
            async with asyncio.timeout(timeout_s + RECEIVE_WAIT_S + 30):
                reason, code = await asyncio.to_thread(
                    _stream_blocking,
                    open_protocol,
                    powershell_command(command),
                    time.monotonic() + timeout_s,
                    stop,
                    out,
                    err,
                    stderr_text,
                )
        except TimeoutError:
            return result(
                status="timeout",
                error=f"tempo esgotado ({timeout_s}s)",
                stdout=out.text(),
                stderr=err.text(),
            )
        except Exception as exc:  # pywinrm/requests levantam tipos variados
            # Só o tipo e a mensagem; a mensagem do requests não inclui a senha.
            return result(status="error", error=f"{type(exc).__name__}: {exc}")
        finally:
            # Cancelamento (ou o prazo acima): a thread para no próximo ciclo e encerra o
            # comando no Windows. Sem efeito quando a thread já terminou.
            stop.set()

        if reason == "timeout":
            return result(
                status="timeout",
                error=f"tempo esgotado ({timeout_s}s)",
                stdout=out.text(),
                stderr=err.text(),
            )
        if reason == "truncated":
            return result(
                status="truncated",
                stdout=out.text(),
                stderr=err.text(),
                truncated=True,
                error="saída excedeu o limite; execução interrompida",
            )
        if reason == "cancelled":  # só se a parada veio de fora sem cancelar esta tarefa
            return result(status="cancelled", stdout=out.text(), stderr=err.text())
        return result(
            status="ok" if code == 0 else "failed",
            exit_code=code,
            stdout=out.text(),
            stderr=err.text().strip(),
        )
