from __future__ import annotations

import os
from pathlib import Path

import pytest

from obsmap import cli, envfile

ROOT = Path(__file__).parent.parent


@pytest.fixture
def env(monkeypatch: pytest.MonkeyPatch) -> dict[str, str]:
    """Ambiente isolado: o que o load() gravar some no fim do teste."""
    isolated = {k: v for k, v in os.environ.items() if not k.startswith(("OBSMAP_", "OTEL_"))}
    monkeypatch.setattr(os, "environ", isolated)
    return isolated


def test_parse_formatos() -> None:
    text = (
        "# comentário\n"
        "\n"
        "OBSMAP_A=1\n"
        'OBSMAP_B="com espaço"\n'
        "export OBSMAP_C='x'\n"
        "OBSMAP_D=http://h:9 # comentário no fim\n"
        "OTEL_EXPORTER_OTLP_ENDPOINT=http://otel:4317\n"
    )
    assert envfile.parse(text) == {
        "OBSMAP_A": "1",
        "OBSMAP_B": "com espaço",
        "OBSMAP_C": "x",
        "OBSMAP_D": "http://h:9",
        "OTEL_EXPORTER_OTLP_ENDPOINT": "http://otel:4317",
    }


@pytest.mark.parametrize("line", ["PATH=/tmp", "OBSMAP_X", "obsmap_x=1", "HTTPS_PROXY=http://x"])
def test_so_chaves_do_obsmap(line: str) -> None:
    with pytest.raises(envfile.EnvFileError, match="linha 1"):
        envfile.parse(line)


def test_ambiente_vence_o_arquivo(tmp_path: Path, env: dict[str, str]) -> None:
    f = tmp_path / "obsmap.env"
    f.write_text("OBSMAP_A=arquivo\nOBSMAP_B=arquivo\n", encoding="utf-8")
    env["OBSMAP_A"] = "terminal"
    loaded = envfile.load(f)
    assert env["OBSMAP_A"] == "terminal" and env["OBSMAP_B"] == "arquivo"
    assert loaded.kept == ["OBSMAP_A"] and loaded.applied == ["OBSMAP_B"]


def test_find(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> None:
    monkeypatch.chdir(tmp_path)
    assert envfile.find(None) is None  # sem arquivo: nada
    (tmp_path / "obsmap.env").write_text("OBSMAP_A=1\n", encoding="utf-8")
    assert envfile.find(None) == Path("obsmap.env")  # ./obsmap.env automático
    env["OBSMAP_ENV_FILE"] = "none"
    assert envfile.find(None) is None  # desligado
    with pytest.raises(envfile.EnvFileError, match="não encontrado"):
        envfile.find("nao-existe.env")


def test_exemplo_local_carrega_as_duas_fontes(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    """O arquivo que o tutorial manda copiar liga Prometheus e Zabbix (falsos)."""
    monkeypatch.chdir(ROOT)
    env["OBSMAP_DATA_DIR"] = str(ROOT / ".pytest_cache" / "envfile-data")
    assert cli.main(["--env-file", "examples/obsmap.env.local", "check-config"]) == 0
    captured = capsys.readouterr()
    assert "configuração de examples" in captured.err
    assert "fonte de dados: prometheus (http://127.0.0.1:9099) + zabbix" in captured.out


def test_arquivo_invalido_e_erro_claro(
    tmp_path: Path, env: dict[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    f = tmp_path / "ruim.env"
    f.write_text("PATH=/tmp\n", encoding="utf-8")
    assert cli.main(["--env-file", str(f), "check-config"]) == 1
    assert "erro no arquivo de configuração" in capsys.readouterr().err
