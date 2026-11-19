"""O Prometheus falso do tutorial conversa corretamente com o datasource real (HTTP de verdade)."""

from __future__ import annotations

import importlib.util
import sys
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import ModuleType

import httpx
import pytest

from mapainfra.config import PrometheusSettings, Thresholds
from mapainfra.datasources.prometheus import PrometheusDatasource
from mapainfra.health import classify
from mapainfra.inventory import load_inventory

ROOT = Path(__file__).parent.parent


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "fake_prometheus", ROOT / "tools/fake_prometheus.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fake_prometheus"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def fake() -> Iterator[str]:
    mod = _load_tool()
    mod.reset()
    server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


async def test_roteiro_do_tutorial(fake: str) -> None:
    inv = load_inventory(ROOT / "examples/inventory.yaml")
    ds = PrometheusDatasource(PrometheusSettings(url=fake))
    t = Thresholds()

    async def status() -> dict[str, str]:
        snap = await ds.fetch(inv.nodes)
        return {name: classify(m, t)[0] for name, m in snap.metrics.items()}

    async def control(path: str) -> None:
        async with httpx.AsyncClient() as c:
            (await c.get(f"{fake}/control/{path}")).raise_for_status()

    assert set((await status()).values()) == {"ok"}

    await control("down/web-02")
    await control("cpu/web-01/96")
    st = await status()
    assert st["web-02"] == "down" and st["web-01"] == "warning" and st["db-01"] == "ok"

    await control("reset")
    assert set((await status()).values()) == {"ok"}
    await ds.aclose()
