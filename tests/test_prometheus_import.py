"""`obsmap import-prometheus`: regras de conversão e o comando contra o Prometheus falso."""

from __future__ import annotations

import importlib.util
import threading
from collections.abc import Iterator
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from obsmap.cli import main
from obsmap.inventory import load_inventory
from obsmap.prometheus_import import Target, build_inventory, host_of

ROOT = Path(__file__).parent.parent


@pytest.mark.parametrize(
    ("instance", "host"),
    [
        ("web-01:9100", "web-01"),
        ("10.0.0.5:9100", "10.0.0.5"),
        ("[2001:db8::1]:9100", "2001:db8::1"),
        ("https://site.exemplo.com/saude", "site.exemplo.com"),
        ("srv-sem-porta", "srv-sem-porta"),
    ],
)
def test_host_do_alvo(instance: str, host: str) -> None:
    assert host_of(instance) == host


def _t(instance: str, job: str, **labels: str) -> Target:
    return Target(instance, {"instance": instance, "job": job, **labels})


def test_conversao_basica() -> None:
    data, report = build_inventory(
        [
            _t("srv-web-01.interno:9100", "node", team="Loja Online"),
            _t("10.0.0.7:9182", "windows-hosts"),
            _t("db-01:9100", "node"),
            _t("prometheus:9090", "prometheus"),
        ],
        os_ids={"db-01:9100": "rocky"},
        nodenames={"db-01:9100": "db-01.interno.exemplo"},
        jobs=["node", "windows*"],
    )
    nodes = {n["name"]: n for n in data["nodes"]}
    assert set(nodes) == {"srv-web-01.interno", "10.0.0.7", "db-01"}
    db = nodes["db-01"]
    assert db == {
        "name": "db-01",
        "group": "node",
        "os": "linux",
        "address": "db-01",
        "distro": "rocky",
        "description": "Prometheus: job node",
        "labels": {"instance": "db-01:9100"},  # o valor exato liga o nó ao Prometheus
    }
    win = nodes["10.0.0.7"]
    assert win["os"] == "windows" and win["distro"] == "windows-server"
    assert win["group"] == "windows-hosts"
    assert all("credential" not in n for n in data["nodes"])  # ninguém executa por padrão
    assert report.targets_seen == 4 and report.imported == 3 and report.skipped_by_job == 1
    assert report.jobs == {"node": 2, "windows-hosts": 1, "prometheus": 1}


def test_grupo_por_outro_label_e_colisao_de_nome() -> None:
    data, _ = build_inventory(
        [
            _t("web-01:9100", "node", team="Loja Online"),
            _t("web-01:9115", "blackbox", team="Loja Online"),
            _t("api:9100", "node"),
        ],
        group_label="team",
    )
    nodes = {n["labels"]["instance"]: n for n in data["nodes"]}
    assert nodes["web-01:9100"]["group"] == "loja-online"
    assert {nodes["web-01:9100"]["name"], nodes["web-01:9115"]["name"]} == {"web-01", "web-01-2"}
    assert nodes["api:9100"]["group"] == "sem-grupo"  # sem o label escolhido
    assert data["groups"]["loja-online"] == {"description": "Prometheus: team=Loja Online"}


def test_distro_estranha_e_ignorada() -> None:
    data, _ = build_inventory([_t("a:9100", "node")], os_ids={"a:9100": "Algo Estranho!"})
    assert "distro" not in data["nodes"][0]


# --- o comando, contra o Prometheus falso -----------------------------------------------------


@pytest.fixture
def fake_prometheus(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    spec = importlib.util.spec_from_file_location("fake_prom", ROOT / "tools/fake_prometheus.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.reset()
    server = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OBSMAP_PROMETHEUS_URL", f"http://127.0.0.1:{server.server_address[1]}")
    yield
    server.shutdown()


def test_comando_gera_inventario_valido(
    fake_prometheus: None, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "inventario.yaml"
    assert main(["import-prometheus", str(out)]) == 0
    inv = load_inventory(out)
    # 6 do inventário de exemplo + 3 que só o Prometheus conhece (os "descobertos")
    assert set(inv.groups) == {"node", "postgres", "windows"}
    assert len(inv.nodes) == 9
    web = inv.get("web-01")
    assert web is not None and web.distro == "ubuntu" and web.labels == {"instance": "web-01:9100"}
    win = inv.get("win-01")
    assert win is not None and win.os == "windows" and win.credential is None
    assert out.read_text(encoding="utf-8").startswith("# Gerado por `obsmap import-prometheus`")
    err = capsys.readouterr().err
    assert "9 alvos; jobs: node (7), postgres (1), windows (1)" in err and "revise" in err

    assert main(["import-prometheus", str(out)]) == 1  # não sobrescreve sem --force
    assert main(["import-prometheus", str(out), "--force", "--job", "windows"]) == 0
    assert [n.name for n in load_inventory(out).nodes] == ["win-01"]


def test_comando_na_saida_padrao_e_filtro_vazio(
    fake_prometheus: None, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["import-prometheus", "-", "--job", "node"]) == 0
    captured = capsys.readouterr()
    assert "web-01" in captured.out and "win-01" not in captured.out
    assert "importados" not in captured.out  # resumo só no stderr
    assert main(["import-prometheus", "-", "--job", "nao-existe"]) == 1


def test_sem_prometheus_configurado(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("OBSMAP_PROMETHEUS_URL", raising=False)
    assert main(["import-prometheus", str(tmp_path / "x.yaml")]) == 1
