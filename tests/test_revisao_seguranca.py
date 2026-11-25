"""Regressão dos achados da revisão de segurança (um teste por achado)."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pyotp
import pytest
import yaml
from fastapi.testclient import TestClient

from obsmap import notify
from obsmap.actions import Action, Catalog
from obsmap.audit import AuditLog
from obsmap.config import Settings
from obsmap.credentials import SSHKeyCredential, WinRMCredential
from obsmap.db import Database
from obsmap.executor.base import CREDENTIAL_UNREADABLE
from obsmap.executor.ssh import HostKeyStore, SSHRunner
from obsmap.executor.winrm import WinRMRunner
from obsmap.inventory import Node
from obsmap.notify import AuditTranslator, Notifier
from obsmap.security.sessions import COOKIE_NAME
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app

ROOT = Path(__file__).parent.parent
EXAMPLES = ROOT / "examples"
SENHA = "senha-bem-comprida-1"


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
        public_url="https://obsmap.exemplo",
    )


# 1. Workflow de publicação não roda para PR de fork com branch chamada "main" -------------


def test_publicacao_so_para_push_deste_repositorio() -> None:
    wf = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
    cond = wf["jobs"]["publicar"]["if"]
    assert "github.event.workflow_run.event == 'push'" in cond
    assert "head_repository.full_name == github.repository" in cond


# 2. Resetar acesso invalida a senha (leitor não usa MFA: só zerar o MFA não bastava) ------


def test_resetar_acesso_de_leitor_invalida_a_senha(tmp_path: Path) -> None:
    state = build_state(_settings(tmp_path))
    try:
        leo = state.users.create("leo", SENHA, Role.READER, ["*"])
        adm = state.users.create("adm", SENHA, Role.ADMIN, ["*"], ["*"])
        secret = pyotp.random_base32()
        state.users.set_pending_totp(adm.id, secret)
        state.users.enable_totp(adm.id, 0)
        with TestClient(create_app(state=state), base_url="https://testserver") as c:
            r = c.post("/api/auth/login", json={"username": "adm", "password": SENHA})
            r = c.post(
                "/api/auth/totp",
                json={"code": pyotp.TOTP(secret).now()},
                headers={"X-CSRF-Token": r.json()["csrf"]},
            )
            csrf = r.json()["csrf"]
            assert (
                c.post(
                    f"/api/admin/users/{leo.id}/invite", headers={"X-CSRF-Token": csrf}
                ).status_code
                == 200
            )
        assert state.users.authenticate("leo", SENHA) is None  # senha antiga não vale mais
    finally:
        state.db.close()


# 3. Placeholder dentro de aspas no catálogo é recusado ----------------------------------


@pytest.mark.parametrize(
    ("os_name", "command"),
    [
        ("linux", 'echo "{msg}"'),
        ("linux", "echo '{msg}'"),
        ("linux", "echo `printf {msg}`"),
        ("windows", 'Write-Host "{msg}"'),
        ("windows", "Get-Item '{msg}'"),
    ],
)
def test_placeholder_entre_aspas_recusado(os_name: str, command: str) -> None:
    with pytest.raises(ValueError, match="dentro de aspas"):
        Action(
            id="x",
            title="x",
            os=os_name,  # type: ignore[arg-type]
            command=command,
            params={"msg": {"type": "string", "pattern": "[a-z]+"}},  # type: ignore[dict-item]
        )


def test_placeholder_fora_de_aspas_continua_valendo() -> None:
    a = Action(
        id="x",
        title="x",
        os="linux",
        command='logger -t "obsmap" {msg}',
        params={"msg": {"type": "string", "pattern": ".+"}},  # type: ignore[dict-item]
    )
    assert a.render({"msg": "$(id)"}) == "logger -t \"obsmap\" '$(id)'"


# 4. Tentativas num IP bloqueado não enchem a auditoria ----------------------------------


def test_login_bloqueado_audita_no_maximo_uma_linha_por_minuto(tmp_path: Path) -> None:
    state = build_state(_settings(tmp_path))
    try:
        with TestClient(create_app(state=state), base_url="https://testserver") as c:
            for i in range(60):  # nomes diferentes: o controle é por IP
                c.post("/api/auth/login", json={"username": f"u{i}", "password": "x" * 12})
        events = [
            line
            for line in state.settings.audit_path.read_text("utf-8").splitlines()
            if '"auth.login_blocked"' in line
        ]
        assert len(events) == 1  # 40 tentativas bloqueadas, 1 linha
    finally:
        state.db.close()


def test_auditoria_de_bloqueio_conta_as_suprimidas(db: Database) -> None:
    from obsmap.security.ratelimit import LoginLimiter

    lim = LoginLimiter(db, 900, 5, 20)
    assert lim.blocked_audit("1.2.3.4", now=1000) == 0
    assert lim.blocked_audit("1.2.3.4", now=1010) is None
    assert lim.blocked_audit("1.2.3.4", now=1020) is None
    assert lim.blocked_audit("1.2.3.4", now=1061) == 2  # grava e informa as 2 suprimidas
    assert lim.blocked_audit("5.6.7.8", now=1062) == 0  # outro IP: independente


# 5. Notificações: dedupe de login bloqueado por IP e teto por minuto ----------------------


async def test_notificacoes_tem_teto_e_dedupe_por_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []

    class Fake:
        name = "fake"

        async def send(self, n: notify.Notification) -> None:
            sent.append(n.event)

        async def aclose(self) -> None:
            pass

    tr = AuditTranslator("https://o", Catalog(actions=[]), lambda _r: None)
    n = Notifier([Fake()], frozenset({"security"}), tr)
    n.start()
    for i in range(5):  # mesmo IP, usuários diferentes: 1 aviso
        n.on_audit({"event": "auth.login_blocked", "actor": f"u{i}", "data": {"ip": "9.9.9.9"}})
    for i in range(50):  # IPs diferentes: limitado pelo teto por minuto
        n.on_audit({"event": "auth.login_blocked", "actor": "x", "data": {"ip": f"10.0.0.{i}"}})
    import asyncio

    await asyncio.sleep(0.05)
    await n.stop()
    assert len(sent) == notify.MAX_PER_MINUTE


# 6. Cookie com prefixo __Host- --------------------------------------------------------


def test_cookie_de_sessao_tem_prefixo_host(tmp_path: Path) -> None:
    state = build_state(_settings(tmp_path))
    try:
        state.users.create("leo", SENHA, Role.READER, ["*"])
        with TestClient(create_app(state=state), base_url="https://testserver") as c:
            r = c.post("/api/auth/login", json={"username": "leo", "password": SENHA})
        cookie = r.headers["set-cookie"]
        assert COOKIE_NAME == "__Host-obsmap_session" and cookie.startswith(COOKIE_NAME + "=")
        low = cookie.lower()
        assert "secure" in low and "path=/" in low and "domain" not in low
    finally:
        state.db.close()


# 7. Pasta de dados criada com 0700 ----------------------------------------------------------


@pytest.mark.skipif(sys.platform == "win32", reason="modo POSIX")
def test_pasta_de_dados_criada_privada(tmp_path: Path) -> None:
    state = build_state(_settings(tmp_path))
    state.db.close()
    assert stat.S_IMODE(os.stat(tmp_path / "data").st_mode) == 0o700


# 8. Credencial ilegível não mostra o caminho do arquivo ao operador -----------------------


async def test_chave_ssh_ilegivel_nao_revela_caminho(tmp_path: Path, db: Database) -> None:
    secret_path = tmp_path / "segredo-interno" / "id_ed25519"
    node = Node(name="web-01", group="web", os="linux", address="127.0.0.1", credential="c")
    cred = SSHKeyCredential(type="ssh_key", username="obsmap", key_file=secret_path)
    r = await SSHRunner(HostKeyStore(db)).run(node, cred, "uptime", 5, 1024)
    assert r.status == "error" and r.error == CREDENTIAL_UNREADABLE
    assert "segredo-interno" not in (r.error or "")


async def test_senha_winrm_ilegivel_nao_revela_caminho(tmp_path: Path) -> None:
    node = Node(name="win-01", group="win", os="windows", address="127.0.0.1", credential="c")
    cred = WinRMCredential(
        type="winrm", username="svc", password_file=tmp_path / "segredo-interno" / "senha"
    )
    r = await WinRMRunner().run(node, cred, "Get-Date", 5, 1024)
    assert r.status == "error" and r.error == CREDENTIAL_UNREADABLE


# 9. Cursor da auditoria no meio de uma linha: erro claro, não 500 --------------------------


def test_cursor_de_auditoria_invalido(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.log")
    for i in range(3):
        log.append("teste", "x", {"i": i})
    with pytest.raises(ValueError, match="cursor"):
        log.page(before=5)
    page = log.page(limit=1)
    assert page.next_cursor is not None
    assert len(log.page(before=page.next_cursor).records) == 2  # cursor válido segue ok
