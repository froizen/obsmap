"""O Zabbix falso de desenvolvimento conversa com o datasource real (HTTP de verdade)."""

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

from obsmap.config import Thresholds, ZabbixSettings
from obsmap.datasources.zabbix import ZabbixDatasource
from obsmap.health import classify
from obsmap.inventory import load_inventory

ROOT = Path(__file__).parent.parent


def _load_tool() -> ModuleType:
    spec = importlib.util.spec_from_file_location("fake_zabbix", ROOT / "tools/fake_zabbix.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fake_zabbix"] = mod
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


async def test_roteiro_com_zabbix(fake: str, tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text("qualquer", encoding="utf-8")
    inv = load_inventory(ROOT / "examples/inventory.yaml")
    ds = ZabbixDatasource(ZabbixSettings(url=fake, token_file=token))
    t = Thresholds()

    async def status() -> dict[str, str]:
        snap = await ds.fetch(inv.nodes)
        assert snap.partial_errors == []
        return {name: classify(m, t)[0] for name, m in snap.metrics.items()}

    async def control(path: str) -> None:
        async with httpx.AsyncClient() as c:
            (await c.get(f"{fake}/control/{path}")).raise_for_status()

    assert set((await status()).values()) == {"ok"}

    await control("down/web-02")
    await control("cpu/web-01/96")
    await control("disk/db-01/93")
    st = await status()
    assert st["web-02"] == "down" and st["web-01"] == "warning" and st["db-01"] == "warning"
    snap = await ds.fetch(inv.nodes)
    assert snap.metrics["web-02"].cpu_pct is None  # itens do agente fora estão velhos
    assert any("not available" in a.name for a in snap.metrics["web-02"].alerts)

    await control("reset")
    assert set((await status()).values()) == {"ok"}
    await ds.aclose()


async def test_sem_token_no_cabecalho_e_recusado(fake: str) -> None:
    async with httpx.AsyncClient() as c:
        r = await c.post(
            f"{fake}/api_jsonrpc.php",
            json={"jsonrpc": "2.0", "method": "host.get", "params": {}, "id": 1},
        )
    assert r.json()["error"]["data"] == "Not authorized."
