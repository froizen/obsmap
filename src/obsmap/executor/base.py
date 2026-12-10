"""Tipos comuns aos executores remotos."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any, Literal, Protocol

from obsmap.credentials import SSHKeyCredential, WinRMCredential
from obsmap.inventory import Node

TargetStatus = Literal["ok", "failed", "timeout", "cancelled", "refused", "error", "truncated"]


# Erro ao ler chave/senha: o detalhe (com o caminho do arquivo) fica só no log do servidor;
# o operador vê esta mensagem, que não revela a estrutura de arquivos do servidor.
CREDENTIAL_UNREADABLE = "não foi possível ler a credencial deste nó (detalhes no log do servidor)"


@dataclass(frozen=True)
class TargetResult:
    node: str
    status: TargetStatus
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    truncated: bool = False
    duration_ms: int = 0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Runner(Protocol):
    async def run(
        self,
        node: Node,
        credential: SSHKeyCredential | WinRMCredential,
        command: str,
        timeout_s: int,
        max_output: int,
    ) -> TargetResult: ...


class CappedBuffer:
    """Acumula bytes até um limite; o excedente é descartado e marcado."""

    def __init__(self, limit: int, on_accept: Callable[[bytes], None] | None = None) -> None:
        self.limit = limit
        self.on_accept = on_accept  # recebe só o que coube (saída ao vivo, executor/live.py)
        self._parts: list[bytes] = []
        self._size = 0
        self.truncated = False

    def add(self, data: bytes) -> bool:
        """Devolve False quando o limite foi atingido."""
        room = self.limit - self._size
        if room <= 0:
            self.truncated = True
            return False
        if len(data) > room:
            data = data[:room]
            self.truncated = True
        self._parts.append(data)
        self._size += len(data)
        if self.on_accept is not None:
            self.on_accept(data)
        return not self.truncated

    def text(self) -> str:
        return b"".join(self._parts).decode("utf-8", errors="replace")
