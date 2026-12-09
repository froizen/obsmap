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

from obsmap.config import PrometheusSettings, Thresholds
from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.health import classify
from obsmap.inventory import load_inventory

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


async def test_cluster_kubernetes_do_tutorial(fake: str) -> None:
    from obsmap import kubernetes as k8s

    inv = load_inventory(ROOT / "examples/inventory.yaml")
    source = k8s.KubeSource(PrometheusDatasource(PrometheusSettings(url=fake)), inv.clusters)

    async def status() -> dict[str, str]:
        snaps, _ = await source.fetch()
        snap = snaps["k8s-demo"]
        assert snap.error is None and snap.partial_errors == []
        return {f"{w.namespace}/{w.name}": k8s.classify(w)[0] for w in snap.workloads}

    async def control(path: str) -> None:
        async with httpx.AsyncClient() as c:
            (await c.get(f"{fake}/control/{path}")).raise_for_status()

    st = await status()
    assert set(st.values()) == {"ok"}
    assert len(st) == 6 and "kube-system/coredns" not in st  # fora da allowlist

    await control("k8s/crash/loja/checkout")
    await control("k8s/sidecar/loja/vitrine")
    await control("k8s/down/pagamentos/api")
    st = await status()
    assert st["loja/checkout"] == "warning" and st["loja/vitrine"] == "warning"
    assert st["pagamentos/api"] == "down" and st["loja/redis"] == "ok"
    snaps, _ = await source.fetch()
    checkout = next(w for w in snaps["k8s-demo"].workloads if w.name == "checkout")
    assert [a.name for a in checkout.alerts] == ["KubePodCrashLooping"]
    app = next(c for c in checkout.pods[0].containers if c.name == "app")
    assert app.waiting_reason == "CrashLoopBackOff" and app.last_terminated_reason == "OOMKilled"

    await control("reset")
    assert set((await status()).values()) == {"ok"}
    await source.aclose()


async def test_descobertos_do_tutorial(fake: str) -> None:
    from obsmap.discovery import DiscoveryService

    inv = load_inventory(ROOT / "examples/inventory.yaml")
    svc = DiscoveryService(PrometheusDatasource(PrometheusSettings(url=fake)), inv)
    result = await svc.current()
    found = {d.instance: d for d in result.items}
    assert set(found) == {"mon-01:9100", "legado-01:9100", "pg-02:9187"}
    assert result.items[0].instance == "legado-01:9100"  # fora do ar vem primeiro
    assert found["legado-01:9100"].alerts == 1 and found["pg-02:9187"].job == "postgres"
    out = await svc.snippet(["mon-01:9100", "pg-02:9187"])
    assert out["nodes"] == ["mon-01", "pg-02"] and out["new_groups"] == ["node", "postgres"]
    assert "distro: debian" in out["yaml"]
    await svc.aclose()
