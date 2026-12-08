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


# --- Prometheus + Zabbix juntos -------------------------------------------------------------


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / f"tools/{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def both() -> Iterator[tuple[str, str]]:
    servers = []
    urls = []
    for name in ("fake_prometheus", "fake_zabbix"):
        mod = _load(name)
        mod.reset()
        server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        urls.append(f"http://127.0.0.1:{server.server_address[1]}")
    yield urls[0], urls[1]
    for s in servers:
        s.shutdown()


def test_check_datasource_com_as_duas_fontes(
    both: tuple[str, str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from obsmap import cli

    prom, zbx = both
    httpx.get(f"{zbx}/control/down/web-02").raise_for_status()  # cai só no Zabbix
    httpx.get(f"{prom}/control/cpu/web-01/96").raise_for_status()  # CPU alta só no Prometheus
    token = tmp_path / "token"
    token.write_text("t", encoding="utf-8")
    monkeypatch.setenv("OBSMAP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("OBSMAP_INVENTORY", str(ROOT / "examples/inventory.yaml"))
    monkeypatch.setenv("OBSMAP_PROMETHEUS_URL", prom)
    monkeypatch.setenv("OBSMAP_ZABBIX_URL", zbx)
    monkeypatch.setenv("OBSMAP_ZABBIX_TOKEN_FILE", str(token))
    monkeypatch.setenv("OBSMAP_PROMETHEUS_QUERY_UP", "min by (instance) (up)")  # = padrão
    assert cli.main(["check-datasource"]) == 0
    out = capsys.readouterr().out
    assert "versão da API: 7.0.0-falso" in out
    assert "consultas: up (própria), cpu (padrão)" in out
    lines = {ln.split()[0]: ln for ln in out.splitlines() if ln.startswith(("web-", "db-"))}
    assert "down" in lines["web-02"] and "[zabbix/high]" in lines["web-02"]
    assert "warning" in lines["web-01"] and "[prometheus/warning]" in lines["web-01"]
    assert " ok " in lines["db-01"]
    assert "[kubernetes] k8s-demo: 6 workloads: 6 ok" in out

    assert cli.main(["check-config"]) == 0
    assert "fonte de dados: prometheus" in capsys.readouterr().out


def test_check_datasource_sem_fonte(monkeypatch: pytest.MonkeyPatch) -> None:
    from obsmap import cli

    monkeypatch.delenv("OBSMAP_PROMETHEUS_URL", raising=False)
    monkeypatch.delenv("OBSMAP_ZABBIX_URL", raising=False)
    assert cli.main(["check-datasource"]) == 1


def test_fake_ctl_controla_as_duas_fontes(
    both: tuple[str, str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """O controlador em Python (alternativa ao curl) derruba, mostra e reseta os falsos."""
    ctl = _load("fake_ctl")
    prom, zbx = both
    monkeypatch.setattr(ctl, "URLS", {"prometheus": prom, "zabbix": zbx})
    assert ctl.main(["zabbix", "down", "db-01"]) == 0
    assert ctl.main(["prometheus", "cpu", "web-01", "96"]) == 0
    out = capsys.readouterr().out
    assert "zabbix: ok (down/db-01)" in out and "prometheus: ok (cpu/web-01/96)" in out
    state = httpx.get(f"{zbx}/control/state").json()
    assert state["db-01"]["up"] == 0
    assert httpx.get(f"{prom}/control/state").json()["web-01:9100"]["cpu"] == 96
    assert ctl.main(["ambos", "reset"]) == 0
    assert httpx.get(f"{zbx}/control/state").json()["db-01"]["up"] == 1
    assert ctl.main(["zabbix", "down", "nao-existe"]) == 1  # erro do falso, sem travar
    assert "host desconhecido" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        ctl.main(["zabbix", "cpu", "web-01"])  # falta o valor
