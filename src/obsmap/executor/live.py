"""Saída das execuções em andamento, só em memória, para o navegador acompanhar ao vivo.

O executor SSH já lê a saída em pedaços (com o teto `max_output_bytes`). Cada pedaço aceito
também vai para cá, por alvo e por stream (stdout/stderr). Nada daqui é gravado: quando a
execução termina, o resultado vai para o banco como sempre e o buffer é descartado.

O executor não recebe nada novo na assinatura: o gerenciador põe o destino da saída numa
variável de contexto antes de chamar o executor, e ela vale só dentro daquela tarefa.
"""

from __future__ import annotations

import asyncio
import codecs
import contextvars
from collections.abc import Callable
from dataclasses import dataclass, field

STREAMS = ("stdout", "stderr")

# (stream, bytes aceitos) -> None; definido pelo gerenciador para a tarefa de um alvo
OutputSink = Callable[[str, bytes], None]
current_sink: contextvars.ContextVar[OutputSink | None] = contextvars.ContextVar(
    "obsmap_live_sink", default=None
)


def emit(stream: str, data: bytes) -> None:
    """Chamado pelo executor a cada pedaço aceito; sem destino, não faz nada."""
    sink = current_sink.get()
    if sink is not None and data:
        sink(stream, data)


@dataclass
class LiveRun:
    """Saída acumulada de uma execução; quem lê guarda até onde já leu (offset por chave)."""

    targets: list[str]
    data: dict[tuple[str, str], bytearray] = field(default_factory=dict)
    done: bool = False
    version: int = 0  # sobe a cada pedaço e no fim: quem espera compara com o que já viu
    _event: asyncio.Event = field(default_factory=asyncio.Event)

    def sink(self, target: str) -> OutputSink:
        def add(stream: str, chunk: bytes) -> None:
            self.data.setdefault((target, stream), bytearray()).extend(chunk)
            self._wake()

        return add

    def finish(self) -> None:
        self.done = True
        self._wake()

    def _wake(self) -> None:
        self.version += 1
        event, self._event = self._event, asyncio.Event()
        event.set()

    async def wait(self, seen: int, timeout_s: float) -> bool:
        """Espera saída nova ou o fim depois da versão `seen`. Falso se o tempo acabou."""
        if self.version != seen:
            return True  # chegou algo entre a última leitura e esta espera
        event = self._event
        try:
            async with asyncio.timeout(timeout_s):
                await event.wait()
        except TimeoutError:
            return False
        return True


@dataclass
class LiveReader:
    """O que um stream (uma aba do navegador) já recebeu de uma execução."""

    run: LiveRun
    seen: int = 0  # versão do buffer na última leitura
    offsets: dict[tuple[str, str], int] = field(default_factory=dict)
    # um decodificador por chave: um caractere UTF-8 pode vir partido entre dois pedaços
    decoders: dict[tuple[str, str], codecs.IncrementalDecoder] = field(default_factory=dict)

    def pending(self) -> list[dict[str, str]]:
        self.seen = self.run.version
        out: list[dict[str, str]] = []
        for key, buf in list(self.run.data.items()):
            start = self.offsets.get(key, 0)
            if start >= len(buf):
                continue
            chunk = bytes(buf[start:])
            self.offsets[key] = start + len(chunk)
            dec = self.decoders.setdefault(key, codecs.getincrementaldecoder("utf-8")("replace"))
            text = dec.decode(chunk)
            if text:
                out.append({"target": key[0], "stream": key[1], "text": text})
        return out


class LiveOutput:
    """Execuções em andamento -> saída acumulada."""

    def __init__(self) -> None:
        self._runs: dict[str, LiveRun] = {}

    def start(self, run_id: str, targets: list[str]) -> LiveRun:
        run = LiveRun(targets=list(targets))
        self._runs[run_id] = run
        return run

    def get(self, run_id: str) -> LiveRun | None:
        return self._runs.get(run_id)

    def finish(self, run_id: str) -> None:
        run = self._runs.pop(run_id, None)
        if run is not None:
            run.finish()

    def __len__(self) -> int:
        return len(self._runs)
