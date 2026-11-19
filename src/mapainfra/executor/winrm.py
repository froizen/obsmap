"""Execução via WinRM (pywinrm), sempre sobre HTTPS.

pywinrm é síncrono: roda em thread. Cancelar a tarefa não interrompe a chamada em
andamento; ela termina sozinha pelo `operation_timeout_sec`, e o resultado é descartado.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from mapainfra.credentials import SSHKeyCredential, WinRMCredential
from mapainfra.executor.base import CappedBuffer, TargetResult
from mapainfra.inventory import Node


def _run_blocking(
    node: Node, cred: WinRMCredential, command: str, timeout_s: int
) -> tuple[int, bytes, bytes]:
    import winrm  # import tardio: só quem usa Windows paga o custo

    session = winrm.Session(
        f"https://{node.address}:{node.effective_port}/wsman",
        auth=(cred.username, cred.read_password()),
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
        try:
            async with asyncio.timeout(timeout_s + 15):
                code, raw_out, raw_err = await asyncio.to_thread(
                    _run_blocking, node, credential, command, timeout_s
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
