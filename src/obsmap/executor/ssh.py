"""Execução via SSH (asyncssh) com chave de host TOFU.

A validação da chave de host acontece na troca de chaves, ANTES da autenticação:
se a chave não bate com a registrada, a conexão é derrubada sem enviar credencial.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Callable
from typing import Any

import asyncssh

from obsmap.credentials import SSHKeyCredential, WinRMCredential
from obsmap.db import Database
from obsmap.executor.base import CREDENTIAL_UNREADABLE, CappedBuffer, TargetResult
from obsmap.executor.live import emit
from obsmap.inventory import Node

CONNECT_TIMEOUT_S = 10
log = logging.getLogger("obsmap.ssh")

ResultFn = Callable[..., TargetResult]


class HostKeyMismatch(Exception):
    pass


class CredentialUnreadable(Exception):
    pass


class HostKeyStore:
    """Chaves de host registradas no primeiro contato (TOFU), por nome de nó."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, node: str) -> str | None:
        row = self.db.one("SELECT public_key FROM host_keys WHERE node = ?", (node,))
        return str(row["public_key"]) if row else None

    def pin(self, node: str, key: asyncssh.SSHKey) -> bool:
        """Registra se ainda não existe. Devolve True se a chave registrada é esta."""
        exported = key.export_public_key("openssh").decode().strip()
        self.db.execute(
            "INSERT OR IGNORE INTO host_keys (node, public_key, fingerprint, first_seen) "
            "VALUES (?,?,?,?)",
            (node, exported, key.get_fingerprint("sha256"), time.time()),
        )
        return self.get(node) == exported

    def forget(self, node: str) -> bool:
        """Para troca legítima de chave (reinstalação): ação de admin, auditada."""
        return self.db.execute("DELETE FROM host_keys WHERE node = ?", (node,)) == 1

    def list(self) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.db.query(
                "SELECT node, fingerprint, first_seen FROM host_keys ORDER BY node"
            )
        ]


def _same_key(pinned: str, key: asyncssh.SSHKey) -> bool:
    return pinned == key.export_public_key("openssh").decode().strip()


class _TOFUClient(asyncssh.SSHClient):
    def __init__(self, store: HostKeyStore, node: str) -> None:
        self._store = store
        self._node = node
        self.unpinned_key: asyncssh.SSHKey | None = None
        self.mismatch = False

    def validate_host_public_key(
        self, host: str, addr: str, port: int, key: asyncssh.SSHKey
    ) -> bool:
        pinned = self._store.get(self._node)
        if pinned is None:
            self.unpinned_key = key  # primeiro contato: registra após conectar
            return True
        if _same_key(pinned, key):
            return True
        self.mismatch = True
        return False


def _no_known_hosts(_host: str, _addr: str, _port: int | None) -> tuple[list[Any], ...]:
    # Lista vazia (e não None) faz o asyncssh chamar validate_host_public_key;
    # também evita ler ~/.ssh/known_hosts do usuário que roda o painel.
    return [], [], []


class SSHRunner:
    def __init__(self, host_keys: HostKeyStore) -> None:
        self.host_keys = host_keys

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

        if not isinstance(credential, SSHKeyCredential):
            return result(status="error", error="credencial do nó não é do tipo ssh_key")

        try:
            async with asyncio.timeout(timeout_s):
                return await self._run(node, credential, command, max_output, result)
        except TimeoutError:
            return result(status="timeout", error=f"tempo esgotado ({timeout_s}s)")
        except CredentialUnreadable:
            return result(status="error", error=CREDENTIAL_UNREADABLE)
        except HostKeyMismatch:
            return result(
                status="refused",
                error="chave de host diferente da registrada (possível MITM); "
                "nenhuma credencial foi enviada",
            )
        except (OSError, asyncssh.Error) as exc:
            return result(status="error", error=f"{type(exc).__name__}: {exc}")

    async def _run(
        self,
        node: Node,
        cred: SSHKeyCredential,
        command: str,
        max_output: int,
        result: ResultFn,
    ) -> TargetResult:
        try:
            passphrase = (
                cred.passphrase_file.read_text(encoding="utf-8").rstrip("\r\n")
                if cred.passphrase_file
                else None
            )
        except OSError as exc:
            log.warning(
                "credencial SSH ilegível",
                extra={"node": node.name, "error": f"{type(exc).__name__}: {exc}"},
            )
            raise CredentialUnreadable from None
        try:
            key = asyncssh.read_private_key(cred.key_file, passphrase)
            client_key: Any = key
            if cred.certificate_file:
                client_key = (key, asyncssh.read_certificate(cred.certificate_file))
        except (OSError, ValueError) as exc:  # arquivo ausente/ilegível, chave ou senha inválida
            # o detalhe (com caminho) só no log do servidor, nunca na tela do operador
            log.warning(
                "credencial SSH ilegível",
                extra={"node": node.name, "error": f"{type(exc).__name__}: {exc}"},
            )
            raise CredentialUnreadable from None

        client: _TOFUClient | None = None

        def factory() -> _TOFUClient:
            nonlocal client
            client = _TOFUClient(self.host_keys, node.name)
            return client

        try:
            conn, _ = await asyncssh.create_connection(
                factory,
                node.address,
                port=node.effective_port,
                username=cred.username,
                client_keys=[client_key],
                known_hosts=_no_known_hosts,
                agent_path=None,
                agent_forwarding=False,
                password=None,
                kbdint_auth=False,
                gss_auth=False,
                gss_host=None,  # nunca tenta Kerberos/SSPI implicitamente
                preferred_auth="publickey",
                config=None,
                connect_timeout=CONNECT_TIMEOUT_S,
            )
        except asyncssh.HostKeyNotVerifiable:
            if client is not None and client.mismatch:
                raise HostKeyMismatch from None
            raise

        async with conn:
            assert client is not None
            if client.unpinned_key is not None and not self.host_keys.pin(
                node.name, client.unpinned_key
            ):
                # outra conexão registrou uma chave diferente no meio tempo
                raise HostKeyMismatch
            outcome = await self._exec(conn, command, max_output, result)
        return outcome

    @staticmethod
    async def _exec(
        conn: asyncssh.SSHClientConnection, command: str, max_output: int, result: ResultFn
    ) -> TargetResult:
        # cada pedaço aceito também vai para quem acompanha ao vivo (se houver)
        out = CappedBuffer(max_output, lambda d: emit("stdout", d))
        err = CappedBuffer(max_output, lambda d: emit("stderr", d))
        async with conn.create_process(command, encoding=None, stdin=asyncssh.DEVNULL) as proc:

            async def pump(stream: Any, buf: CappedBuffer) -> None:
                while chunk := await stream.read(8192):
                    if not buf.add(chunk):
                        proc.close()  # limite atingido: encerra o canal
                        return

            await asyncio.gather(pump(proc.stdout, out), pump(proc.stderr, err))
            if out.truncated or err.truncated:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(proc.wait_closed(), 2)
                return result(
                    status="truncated",
                    stdout=out.text(),
                    stderr=err.text(),
                    truncated=True,
                    error="saída excedeu o limite; execução interrompida",
                )
            completed = await proc.wait()
        code = completed.exit_status
        return result(
            status="ok" if code == 0 else "failed",
            exit_code=code,
            stdout=out.text(),
            stderr=err.text(),
        )
