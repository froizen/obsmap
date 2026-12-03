from __future__ import annotations

import json
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pyotp
import pytest
from fastapi.testclient import TestClient

from obsmap.config import Settings
from obsmap.executor.base import TargetResult
from obsmap.inventory import Link, Node
from obsmap.security.sessions import COOKIE_NAME
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.state import AppState

EXAMPLES = Path(__file__).parent.parent / "examples"
SENHA = "senha-bem-comprida-1"
BASE = "https://testserver"


class FakeRunner:
    async def run(
        self, node: Node, credential: Any, command: str, timeout_s: int, max_output: int
    ) -> TargetResult:
        return TargetResult(node.name, "ok", exit_code=0, stdout=f"rodou {command}")


@pytest.fixture
def state(tmp_path: Path) -> Iterator[AppState]:
    creds = tmp_path / "credentials.yaml"
    creds.write_text("credentials:\n  linux-padrao: {type: ssh_key, username: u, key_file: /x}\n")
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=creds,
    )
    st = build_state(settings, runners={"linux": FakeRunner()})
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url=BASE) as c:
        yield c


def _mfa_user(state: AppState, name: str, role: Role, **kw: Any) -> pyotp.TOTP:
    user = state.users.create(name, SENHA, role, **kw)
    secret = pyotp.random_base32()
    state.users.set_pending_totp(user.id, secret)
    state.users.enable_totp(user.id, 0)
    return pyotp.TOTP(secret)


def _login(client: TestClient, name: str, otp: pyotp.TOTP | None = None, offset: int = 0) -> str:
    r = client.post("/api/auth/login", json={"username": name, "password": SENHA})
    assert r.status_code == 200, r.text
    if otp is not None:
        assert r.json()["next"] == "totp"
        r = client.post(
            "/api/auth/totp",
            json={"code": otp.at(time.time() + offset)},
            headers={"X-CSRF-Token": r.json()["csrf"]},
        )
        assert r.status_code == 200, r.text
    csrf: str = r.json()["csrf"]
    return csrf


# --- transporte e cabeçalhos ------------------------------------------------------


def test_cabecalhos_de_seguranca(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200
    csp = r.headers["content-security-policy"]
    assert "unsafe-inline" not in csp and "script-src 'self'" in csp
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "max-age" in r.headers["strict-transport-security"]


def test_http_fora_de_localhost_recusado(state: AppState) -> None:
    with TestClient(create_app(state=state), base_url="http://painel.exemplo") as c:
        assert c.get("/healthz").status_code == 400


def test_html_sem_script_inline_nem_cdn() -> None:
    html = (Path(__file__).parent.parent / "src/obsmap/web/static/index.html").read_text()
    assert "<script>" not in html and "style=" not in html
    assert "http://" not in html and "https://" not in html


# --- login, cookies, sessão -------------------------------------------------------------


def test_login_leitor_e_flags_do_cookie(client: TestClient, state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["web"])
    r = client.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
    assert r.status_code == 200 and r.json()["next"] is None
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie
    inv = client.get("/api/inventory").json()
    assert {n["group"] for n in inv["nodes"]} == {"web"}  # só o grupo permitido
    assert all("address" not in n for n in inv["nodes"])
    assert all("credential" not in n for n in inv["nodes"])
    assert all(n["credential_ok"] is True for n in inv["nodes"])  # linux-padrao configurada
    links = {n["name"]: [link["name"] for link in n["links"]] for n in inv["nodes"]}
    assert links["web-01"] == ["Grafana", "Logs", "Zabbix", "Prometheus"]  # "Procedimento": db
    logs = next(
        lk
        for n in inv["nodes"]
        if n["name"] == "web-01"
        for lk in n["links"]
        if lk["name"] == "Logs"
    )
    assert logs["icon"] == "grafana"
    panes = json.loads(parse_qs(urlsplit(logs["url"]).query)["panes"][0])
    assert panes["a"]["queries"][0]["expr"] == '{host="web-01"}'  # JSON válido, nó certo


def test_inventario_traz_atalhos_prontos(client: TestClient, state: AppState) -> None:
    link = Link(name="Grafana", url="https://g.exemplo/d/x?var-instance={labels.instance}")
    state.inventory = state.inventory.model_copy(update={"links": [link]})
    state.users.create("leitor", SENHA, Role.READER, groups=["web"])
    client.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
    nodes = {n["name"]: n for n in client.get("/api/inventory").json()["nodes"]}
    assert nodes["web-01"]["links"] == [
        {
            "name": "Grafana",
            "url": "https://g.exemplo/d/x?var-instance=web-01%3A9100",
            "icon": "grafana",
        }
    ]


def test_login_falho_generico_e_rate_limit(client: TestClient, state: AppState) -> None:
    state.users.create("alvo", SENHA, Role.READER)
    for _ in range(5):
        r = client.post("/api/auth/login", json={"username": "alvo", "password": "errada-errada"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"username": "alvo", "password": SENHA})
    assert r.status_code == 429  # bloqueado mesmo com a senha certa
    r = client.post("/api/auth/login", json={"username": "nao-existe", "password": "x"})
    assert r.json()["detail"] in {
        "usuário ou senha inválidos",
        "muitas tentativas; aguarde alguns minutos",
    }


def test_logout_invalida_cookie_no_servidor(client: TestClient, state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["*"])
    csrf = _login(client, "leitor")
    roubado = client.cookies.get(COOKIE_NAME)
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    client.cookies.set(COOKIE_NAME, roubado or "")
    assert client.get("/api/inventory").status_code == 401


def test_csrf_obrigatorio(client: TestClient, state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER)
    csrf = _login(client, "leitor")
    assert client.post("/api/auth/logout").status_code == 403
    assert client.post("/api/auth/logout", headers={"X-CSRF-Token": "x"}).status_code == 403
    r = client.post(
        "/api/auth/logout", headers={"X-CSRF-Token": csrf, "Origin": "https://malicioso.exemplo"}
    )
    assert r.status_code == 403


# --- MFA ---------------------------------------------------------------------------


def test_operador_precisa_cadastrar_totp(client: TestClient, state: AppState) -> None:
    state.users.create("op", SENHA, Role.OPERATOR, groups=["web"], actions=["uptime"])
    r = client.post("/api/auth/login", json={"username": "op", "password": SENHA})
    assert r.json()["next"] == "enroll"
    csrf = r.json()["csrf"]
    antes = client.cookies.get(COOKIE_NAME)
    assert client.get("/api/inventory").status_code == 401  # MFA pendente
    setup = client.post("/api/auth/totp/setup", headers={"X-CSRF-Token": csrf}).json()
    assert setup["uri"].startswith("otpauth://")
    code = pyotp.TOTP(setup["secret"]).now()
    r = client.post("/api/auth/totp/confirm", json={"code": code}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json()["mfa_ok"]
    assert client.cookies.get(COOKIE_NAME) != antes  # token rotacionado
    assert client.get("/api/inventory").status_code == 200
    # não dá para recadastrar por conta própria
    csrf = r.json()["csrf"]
    assert client.post("/api/auth/totp/setup", headers={"X-CSRF-Token": csrf}).status_code == 409


def test_totp_errado_e_replay(client: TestClient, state: AppState) -> None:
    otp = _mfa_user(state, "op", Role.OPERATOR)
    r = client.post("/api/auth/login", json={"username": "op", "password": SENHA})
    csrf = r.json()["csrf"]
    bad = client.post("/api/auth/totp", json={"code": "000000"}, headers={"X-CSRF-Token": csrf})
    assert bad.status_code == 401
    code = otp.now()
    ok = client.post("/api/auth/totp", json={"code": code}, headers={"X-CSRF-Token": csrf})
    assert ok.status_code == 200
    # nova sessão tentando reaproveitar o mesmo código
    client.cookies.clear()
    r = client.post("/api/auth/login", json={"username": "op", "password": SENHA})
    replay = client.post(
        "/api/auth/totp", json={"code": code}, headers={"X-CSRF-Token": r.json()["csrf"]}
    )
    assert replay.status_code == 401


# --- execução e RBAC --------------------------------------------------------------------


def test_executar_acao(client: TestClient, state: AppState) -> None:
    otp = _mfa_user(state, "op", Role.OPERATOR, groups=["web"], actions=["uptime"])
    csrf = _login(client, "op", otp)
    h = {"X-CSRF-Token": csrf}
    acts = [a["id"] for a in client.get("/api/actions").json()]
    assert acts == ["uptime"]
    r = client.post("/api/runs", json={"action": "uptime", "targets": ["web-01"]}, headers=h)
    assert r.status_code == 201, r.text
    run_id = r.json()["id"]
    for _ in range(50):
        run = client.get(f"/api/runs/{run_id}").json()
        if run["status"] != "running":
            break
        time.sleep(0.02)
    assert run["status"] == "succeeded"
    assert run["results"][0]["stdout"] == "rodou uptime"
    bad = client.post("/api/runs", json={"action": "uptime", "targets": ["192.0.2.11"]}, headers=h)
    assert bad.status_code == 404
    bad = client.post("/api/runs", json={"action": "uptime", "targets": ["db-01"]}, headers=h)
    assert bad.status_code == 403
    extra = client.post(
        "/api/runs", json={"action": "uptime", "targets": ["web-01"], "command": "rm"}, headers=h
    )
    assert extra.status_code == 422  # campo desconhecido recusado


def test_previa_do_comando_e_leitor_acompanha(client: TestClient, state: AppState) -> None:
    otp = _mfa_user(state, "op", Role.OPERATOR, groups=["web"], actions=["uptime"])
    h = {"X-CSRF-Token": _login(client, "op", otp)}
    body = {"action": "uptime", "targets": ["web-01"]}
    assert client.post("/api/runs/preview", json=body).status_code == 403  # sem CSRF
    r = client.post("/api/runs/preview", json=body, headers=h)
    assert r.status_code == 200 and r.json()["command"] == "uptime"
    bad = client.post("/api/runs/preview", json={**body, "targets": ["db-01"]}, headers=h)
    assert bad.status_code == 403
    assert client.get("/api/runs").json() == []  # a prévia não cria execução
    run_id = client.post("/api/runs", json=body, headers=h).json()["id"]
    for _ in range(50):
        if client.get(f"/api/runs/{run_id}").json()["status"] != "running":
            break
        time.sleep(0.02)
    client.post("/api/auth/logout", headers=h)

    state.users.create("leitor", SENHA, Role.READER, groups=["web"])
    h = {"X-CSRF-Token": _login(client, "leitor")}
    run = client.get(f"/api/runs/{run_id}").json()
    assert run["command"] == "uptime" and run["requester"] == "op"
    assert run["output_visible"] is False and "stdout" not in run["results"][0]
    assert client.post("/api/runs/preview", json=body, headers=h).status_code == 403


def test_leitor_nao_executa_nem_ve_auditoria(client: TestClient, state: AppState) -> None:
    state.users.create("leitor", SENHA, Role.READER, groups=["*"], actions=["*"])
    csrf = _login(client, "leitor")
    r = client.post(
        "/api/runs",
        json={"action": "uptime", "targets": ["web-01"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 403
    assert client.get("/api/audit").status_code == 403
    assert client.get("/api/actions").json() == []


def test_admin_auditoria_e_desativacao(client: TestClient, state: AppState) -> None:
    otp = _mfa_user(state, "adm", Role.ADMIN, groups=["*"], actions=["*"])
    alvo = state.users.create("leitor", SENHA, Role.READER)
    token_leitor, _ = state.sessions.create(alvo.id, "", "", mfa_ok=True)
    csrf = _login(client, "adm", otp)
    page = client.get("/api/audit?limit=2").json()
    assert len(page["records"]) == 2 and page["next"] is not None
    r = client.patch(
        f"/api/admin/users/{alvo.id}", json={"disabled": True}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 200 and r.json()["disabled"]
    assert state.sessions.get(token_leitor) is None  # sessão derrubada na hora
    me = state.users.get_by_username("adm")
    assert me is not None
    r = client.patch(
        f"/api/admin/users/{me.id}", json={"role": "reader"}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 400


def test_inventario_indica_no_sem_credencial(tmp_path: Path) -> None:
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
    )
    st = build_state(settings, runners={"linux": FakeRunner()})
    st.users.create("leitor", SENHA, Role.READER, groups=["*"])
    with TestClient(create_app(state=st), base_url="https://testserver") as c:
        c.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
        nodes = c.get("/api/inventory").json()["nodes"]
    st.db.close()
    assert nodes and all(n["credential_ok"] is False for n in nodes)


# --- etapa 3: runbook com verificação, de ponta a ponta pela API ------------------------


class UpDS:
    name = "fake"

    async def fetch(self, nodes: list[Node]) -> Any:
        from obsmap.datasources.base import NodeMetrics, Snapshot

        return Snapshot({n.name: NodeMetrics(up=True) for n in nodes})

    async def aclose(self) -> None:
        pass


def test_runbook_verifica_pela_api(tmp_path: Path) -> None:
    actions = tmp_path / "actions.yaml"
    actions.write_text(
        "actions:\n"
        "  - id: fix\n"
        "    title: Corrigir\n"
        "    os: linux\n"
        "    command: corrigir\n"
        "    alerts: [InstanceDown]\n"
        "    targets: {groups: [web]}\n"
        "    verify: {expect: ok, timeout_s: 10}\n",
        encoding="utf-8",
    )
    creds = tmp_path / "credentials.yaml"
    creds.write_text("credentials:\n  linux-padrao: {type: ssh_key, username: u, key_file: /x}\n")
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=actions,
        credentials_path=creds,
        health_interval_s=2,
    )
    st = build_state(settings, runners={"linux": FakeRunner()}, datasource=UpDS())
    otp = _mfa_user(st, "op", Role.OPERATOR, groups=["*"], actions=["*"])
    with TestClient(create_app(state=st), base_url=BASE) as c:
        csrf = _login(c, "op", otp)
        h = {"X-CSRF-Token": csrf}
        view = c.get("/api/actions").json()[0]
        assert view["alerts"] == ["InstanceDown"] and view["verify"]["expect"] == "ok"
        # fora dos alvos permitidos: recusado no servidor
        r = c.post("/api/runs", json={"action": "fix", "targets": ["db-01"]}, headers=h)
        assert r.status_code == 403
        run = c.post("/api/runs", json={"action": "fix", "targets": ["web-02"]}, headers=h).json()
        for _ in range(200):
            run = c.get(f"/api/runs/{run['id']}").json()
            if run["verification"]:
                break
            time.sleep(0.02)
    st.db.close()
    assert run["status"] == "succeeded"
    assert run["verification"]["result"] == "passed"
    assert run["verification"]["nodes"] == {"web-02": "ok"}
    assert "run.verified" in (tmp_path / "data" / "audit.log").read_text(encoding="utf-8")
