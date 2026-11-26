"""Avisos de mudança para os streams ao vivo (SSE): versões por tópico e limite de conexões."""

from __future__ import annotations

import asyncio
from collections import Counter
from typing import Any

TOPICS = ("health", "runs")
MAX_STREAMS = 200
MAX_STREAMS_PER_USER = 5


class Hub:
    """Contadores de versão por tópico; quem espera acorda quando algum deles muda.

    `bump` pode ser chamado de qualquer thread (as rotas síncronas rodam num pool de
    threads e gravam a auditoria de lá); a mudança é aplicada no event loop.
    """

    def __init__(
        self, max_streams: int = MAX_STREAMS, max_per_user: int = MAX_STREAMS_PER_USER
    ) -> None:
        self.versions: dict[str, int] = dict.fromkeys(TOPICS, 0)
        self.max_streams = max_streams
        self.max_per_user = max_per_user
        self._loop: asyncio.AbstractEventLoop | None = None
        self._event = asyncio.Event()
        self._open: Counter[int] = Counter()

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def bump(self, topic: str) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            self._bump(topic)
        else:
            loop.call_soon_threadsafe(self._bump, topic)

    def _bump(self, topic: str) -> None:
        self.versions[topic] += 1
        event, self._event = self._event, asyncio.Event()
        event.set()

    def on_audit(self, record: dict[str, Any]) -> None:
        """Ouvinte da auditoria: toda mudança de estado de execução gera um `run.*`."""
        if str(record.get("event", "")).startswith("run."):
            self.bump("runs")

    def snapshot(self) -> dict[str, int]:
        return dict(self.versions)

    async def wait(self, seen: dict[str, int], timeout_s: float) -> bool:
        """Espera alguma versão mudar em relação a `seen`. Falso se o tempo acabou."""
        if self.versions != seen:
            return True
        event = self._event
        try:
            async with asyncio.timeout(timeout_s):
                await event.wait()
        except TimeoutError:
            return False
        return True

    # --- limite de conexões -------------------------------------------------------------

    def can_open(self, user_id: int) -> bool:
        return (
            sum(self._open.values()) < self.max_streams and self._open[user_id] < self.max_per_user
        )

    def opened(self, user_id: int) -> None:
        self._open[user_id] += 1

    def closed(self, user_id: int) -> None:
        self._open[user_id] -= 1
        if self._open[user_id] <= 0:
            del self._open[user_id]

    @property
    def open_streams(self) -> int:
        return sum(self._open.values())
