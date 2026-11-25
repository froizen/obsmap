"""Execução via WinRM (pywinrm), sempre sobre HTTPS.

pywinrm é síncrono: roda em thread. Cancelar a tarefa não interrompe a chamada em
andamento; ela termina sozinha pelo `operation_timeout_sec`, e o resultado é descartado.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from obsmap.credentials import SSHKeyCredential, WinRMCredential
from obsmap.executor.base import CREDENTIAL_UNREADABLE, CappedBuffer, TargetResult
from obsmap.inventory import Node

log = logging.getLogger("obsmap.winrm")


def _run_blocking(
    node: Node, cred: WinRMCredential, password: str, command: str, timeout_s: int
) -> tuple[int, bytes, bytes]:
    import winrm  # import tardio: só quem usa Windows paga o custo

    session = winrm.Session(
        f"https://{node.address}:{node.effective_port}/wsman",
        auth=(cred.username, password),
        transport=cred.transport,
        server_cert_validation="validate" if cred.verify_tls else "ignore",
        ca_trust_path=str(cred.ca_file) if cred.ca_file else "legacy_requests",
        operation_timeout_sec=timeout_s,
        read_timeout_sec=timeout_s + 10,
    )
    r = session.run_ps(command)
    return int(r.status_code), bytes(r.std_out), bytes(r.std_err)


class WinRMRunner:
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
        try:
            async with asyncio.timeout(timeout_s + 15):
                code, raw_out, raw_err = await asyncio.to_thread(
                    _run_blocking, node, credential, password, command, timeout_s
                )
        except TimeoutError:
            return result(status="timeout", error=f"tempo esgotado ({timeout_s}s)")
        except Exception as exc:  # pywinrm/requests levantam tipos variados
            # Só o tipo e a mensagem; a mensagem do requests não inclui a senha.
            return result(status="error", error=f"{type(exc).__name__}: {exc}")

        out, err = CappedBuffer(max_output), CappedBuffer(max_output)
        out.add(raw_out)
        err.add(raw_err)
        truncated = out.truncated or err.truncated
        return result(
            status="ok" if code == 0 else "failed",
            exit_code=code,
            stdout=out.text(),
            stderr=err.text(),
            truncated=truncated,
        )
