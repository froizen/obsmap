"""`obsmap import-zabbix`: regras de conversão e o comando contra o Zabbix falso."""

from __future__ import annotations

import importlib.util
import sys
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from obsmap.cli import main
from obsmap.inventory import load_inventory
from obsmap.zabbix_import import build_inventory, fetch_hosts, slug

ROOT = Path(__file__).parent.parent


def _host(host: str, groups: list[str], templates: list[str] = (), **kw: Any) -> dict[str, Any]:  # type: ignore[assignment]
    return {
        "hostid": kw.pop("hostid", "1"),
        "host": host,
        "name": kw.pop("name", host),
        "hostgroups": [{"name": g} for g in groups],
        "parentTemplates": [{"name": t} for t in templates],
        "interfaces": kw.pop(
            "interfaces", [{"type": "1", "main": "1", "useip": "1", "ip": "10.0.0.1", "dns": ""}]
        ),
    }


def test_slug() -> None:
    assert slug("SRV-Web 01 (São Paulo)") == "srv-web-01-sao-paulo"
    assert slug("Infra/Aplicação") == "infra-aplicacao"
    assert slug("---") == ""
    assert len(slug("a" * 100)) == 63


def test_conversao_basica() -> None:
    data, report = build_inventory(
        [
            _host(
                "SRV-WEB01",
                ["Infra/Web", "Linux servers"],
                ["Nginx by Zabbix agent"],
                name="Web principal",
            ),
            _host("SQL01", ["Infra/Bancos"], ["Windows by Zabbix agent", "MSSQL by ODBC"]),
            _host(
                "sw-core",
                ["Infra/Rede"],
                interfaces=[
                    {"type": "2", "main": "1", "useip": "0", "ip": "", "dns": "sw.interno"}
                ],
            ),
        ],
        ["Infra/*"],
        "Infra/",
    )
    nodes = {n["name"]: n for n in data["nodes"]}
    assert set(data["groups"]) == {"web", "bancos", "rede"}
    assert data["groups"]["web"] == {"description": "Zabbix: Infra/Web"}
    web = nodes["srv-web01"]
    assert web == {
        "name": "srv-web01",
        "group": "web",
        "os": "linux",
        "kind": "web",
        "address": "10.0.0.1",
        "description": "Web principal",
        "labels": {"zabbix_host": "SRV-WEB01"},  # o nome técnico exato liga ao Zabbix
    }
    assert nodes["sql01"]["os"] == "windows" and nodes["sql01"]["kind"] == "database"
    assert nodes["sw-core"]["kind"] == "network" and nodes["sw-core"]["address"] == "sw.interno"
    assert all("credential" not in n for n in data["nodes"])  # ninguém executa por padrão
    assert report.imported == 3
    assert sorted(report.renamed) == [("SQL01", "sql01"), ("SRV-WEB01", "srv-web01")]


def test_filtro_grupo_e_discovered() -> None:
    data, report = build_inventory(
        [
            _host("a", ["Discovered hosts", "Linux servers"]),
            _host("b", ["Discovered hosts"]),
            _host("c", ["Clientes/X"]),
        ],
        ["Linux servers", "Discovered hosts"],
    )
    groups = {n["name"]: n["group"] for n in data["nodes"]}
    assert groups == {"a": "linux-servers", "b": "discovered-hosts"}  # só se for o único
    assert report.skipped_no_group == ["c"]


def test_nomes_que_colidem() -> None:
    data, _ = build_inventory(
        [_host("Web 01", ["g"]), _host("web-01", ["g"]), _host("WEB_01", ["g"])]
    )
    assert sorted(n["name"] for n in data["nodes"]) == ["web-01", "web-01-2", "web_01"]


class _StubDS:
    def __init__(self, version: str) -> None:
        self._version = version
        self.params: dict[str, Any] = {}

    async def version(self) -> str:
        return self._version

    async def call(self, method: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        assert method == "host.get"
        self.params = params
        return []


@pytest.mark.parametrize(
    ("version", "param"), [("6.0.30", "selectGroups"), ("7.0.5", "selectHostGroups")]
)
async def test_parametro_de_grupos_por_versao(version: str, param: str) -> None:
    ds = _StubDS(version)
    await fetch_hosts(ds)  # type: ignore[arg-type]
    assert param in ds.params and ds.params["monitored_hosts"] is True


# --- o comando, contra o Zabbix falso -------------------------------------------------------


@pytest.fixture
def fake_zabbix(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    spec = importlib.util.spec_from_file_location("fake_zabbix", ROOT / "tools/fake_zabbix.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fake_zabbix"] = mod
    spec.loader.exec_module(mod)
    mod.reset()
    server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = tmp_path / "token"
    token.write_text("qualquer", encoding="utf-8")
    monkeypatch.setenv("OBSMAP_ZABBIX_URL", f"http://127.0.0.1:{server.server_address[1]}")
    monkeypatch.setenv("OBSMAP_ZABBIX_TOKEN_FILE", str(token))
    yield
    server.shutdown()


def test_comando_gera_inventario_valido(
    fake_zabbix: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "inventario.yaml"
    assert (
        main(["import-zabbix", str(out), "--hostgroup", "Infra/*", "--strip-prefix", "Infra/"]) == 0
    )
    inv = load_inventory(out)
    assert set(inv.groups) == {"web", "bancos", "windows", "aplicacao"}
    assert len(inv.nodes) == 6
    win = inv.get("win-01")
    assert win is not None and win.os == "windows" and win.credential is None
    assert win.labels == {"zabbix_host": "win-01"}
    assert out.read_text(encoding="utf-8").startswith("# Gerado por `obsmap import-zabbix`")
    err = capsys.readouterr().err
    assert "6 nós em 4 grupos" in err and "revise" in err

    # não sobrescreve sem --force
    assert main(["import-zabbix", str(out)]) == 1
    assert main(["import-zabbix", str(out), "--force"]) == 0


def test_comando_na_saida_padrao(fake_zabbix: None, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["import-zabbix", "-", "--hostgroup", "Infra/Web"]) == 0
    captured = capsys.readouterr()
    assert "web-01" in captured.out and "db-01" not in captured.out
    assert "importados" not in captured.out  # resumo só no stderr


def test_sem_zabbix_configurado(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("OBSMAP_ZABBIX_URL", raising=False)
    assert main(["import-zabbix", str(tmp_path / "x.yaml")]) == 1
