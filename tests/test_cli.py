from __future__ import annotations

from pathlib import Path

import pytest

from obsmap import cli

EXAMPLES = Path(__file__).parent.parent / "examples"


@pytest.fixture(autouse=True)
def _env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OBSMAP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("OBSMAP_INVENTORY", str(EXAMPLES / "inventory.yaml"))
    monkeypatch.setenv("OBSMAP_ACTIONS", str(EXAMPLES / "actions.yaml"))
    monkeypatch.setattr(cli.getpass, "getpass", lambda _prompt="": "senha-bem-comprida-1")


def test_criar_usuario_e_verificar_auditoria(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        cli.main(["create-user", "ana", "--role", "operator", "--groups", "web", "--actions", "*"])
        == 0
    )
    assert "MFA" in capsys.readouterr().out
    assert cli.main(["create-user", "ana", "--role", "reader"]) == 1
    assert cli.main(["list-users"]) == 0
    assert "ana" in capsys.readouterr().out
    assert cli.main(["verify-audit"]) == 0

    audit = tmp_path / "audit.log"
    audit.write_text(audit.read_text().replace("operator", "admin"))
    assert cli.main(["verify-audit"]) == 2


def test_check_config(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["check-config"]) == 0
    out = capsys.readouterr().out
    assert "6 nós" in out and "não configuradas" in out


def test_check_config_com_cluster_so_leitura(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        "groups: {web: {}}\n"
        "clusters:\n  - {name: k8s-demo, namespaces: {loja: web, pagamentos: web}}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OBSMAP_INVENTORY", str(inv))
    monkeypatch.setenv("OBSMAP_READ_ONLY", "1")
    monkeypatch.delenv("OBSMAP_PROMETHEUS_URL", raising=False)
    assert cli.main(["check-config"]) == 0
    out = capsys.readouterr().out
    assert "0 nós em 1 grupos" in out and "cluster k8s-demo: 2 namespace(s)" in out
    assert "precisam do Prometheus" in out


def test_serve_recusa_rede_sem_tls() -> None:
    assert cli.main(["serve", "--host", "0.0.0.0"]) == 1


def test_url_publica_http_recusada(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OBSMAP_PUBLIC_URL", "http://painel.exemplo")
    assert cli.main(["check-config"]) == 1


def test_check_config_avisa_runbook_com_alvo_inexistente(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    actions = tmp_path / "actions.yaml"
    actions.write_text(
        "actions:\n  - {id: a, title: a, os: linux, command: x, targets: {groups: [nao-existe]}}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OBSMAP_ACTIONS", str(actions))
    assert cli.main(["check-config"]) == 0
    out = capsys.readouterr().out
    assert "fora do inventário: nao-existe" in out
    assert "não pode rodar em nenhum nó" in out


def test_versao(capsys: pytest.CaptureFixture[str]) -> None:
    from obsmap import __version__
    from obsmap.cli import main

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"obsmap {__version__}"


def test_check_config_runbooks_de_cluster(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    inv = tmp_path / "inventory.yaml"
    inv.write_text(
        "groups: {web: {}, app: {}}\n"
        "clusters:\n"
        "  - {name: k8s-demo, namespaces: {loja: web}, credential: k8s}\n"
        "  - {name: outro, namespaces: {loja: web}, credential: ssh}\n",
        encoding="utf-8",
    )
    actions = tmp_path / "actions.yaml"
    actions.write_text(
        "actions:\n"
        "  - {id: restart, title: r, os: kubernetes, operation: rollout-restart}\n"
        "  - {id: so-app, title: a, os: kubernetes, operation: rollout-restart,"
        " targets: {groups: [app]}}\n",
        encoding="utf-8",
    )
    creds = tmp_path / "credentials.yaml"
    creds.write_text(
        "credentials:\n"
        "  k8s: {type: kubernetes, server: 'https://k8s.exemplo.interno:6443',"
        " token_file: /run/secrets/k8s}\n"
        "  ssh: {type: ssh_key, username: u, key_file: /run/secrets/k}\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("OBSMAP_INVENTORY", str(inv))
    monkeypatch.setenv("OBSMAP_ACTIONS", str(actions))
    monkeypatch.setenv("OBSMAP_CREDENTIALS", str(creds))
    assert cli.main(["check-config"]) == 0
    out = capsys.readouterr().out
    assert "cluster k8s-demo: runbooks agem pela API em https://k8s.exemplo.interno:6443" in out
    assert "cluster outro: credencial ssh não é do tipo kubernetes" in out
    assert "runbook so-app não pode rodar em nenhum cluster com credencial" in out
    assert "runbook restart não pode" not in out


def test_check_config_confere_o_sso(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = tmp_path / "oidc.secret"
    secret.write_text("x")
    monkeypatch.setenv("OBSMAP_OIDC_ISSUER", "https://idp.exemplo.com/realms/obsmap")
    monkeypatch.setenv("OBSMAP_OIDC_CLIENT_ID", "obsmap")
    monkeypatch.setenv("OBSMAP_OIDC_CLIENT_SECRET_FILE", str(secret))
    monkeypatch.setenv("OBSMAP_SSO_MAPPINGS", str(EXAMPLES / "sso.yaml"))
    assert cli.main(["check-config"]) == 0
    assert "sso: https://idp.exemplo.com/realms/obsmap (3 grupo(s)" in capsys.readouterr().out
    bad = tmp_path / "sso.yaml"
    bad.write_text("mappings:\n  - {idp_group: x, role: operator, actions: [nao-existe]}\n")
    monkeypatch.setenv("OBSMAP_SSO_MAPPINGS", str(bad))
    assert cli.main(["check-config"]) == 1
    assert "nao-existe" in capsys.readouterr().err
