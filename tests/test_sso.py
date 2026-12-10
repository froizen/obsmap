"""SSO (OpenID Connect): mapeamento, configuração, conferência do id_token, fluxo e rotas.

O provedor é falso, em memória (httpx.MockTransport), mas assina com RSA de verdade: o
cliente confere assinatura, algoritmo, issuer, público, nonce e PKCE como faria em produção.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pyotp
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from obsmap.config import ConfigError, Settings, SsoSettings, load_settings
from obsmap.db import Database
from obsmap.security.oidc import OidcClient, OidcError
from obsmap.security.sessions import COOKIE_NAME
from obsmap.security.sso import SsoError, load_mappings
from obsmap.security.sso_flow import username_from
from obsmap.security.users import Role
from obsmap.web.app import build_state, create_app
from obsmap.web.routes_auth import SSO_COOKIE
from obsmap.web.state import AppState

EXAMPLES = Path(__file__).parent.parent / "examples"
ISSUER = "https://idp.exemplo.com/realms/obsmap"
CLIENT = "obsmap"
BASE = "https://testserver"
SENHA = "senha-bem-comprida-1"

SSO_YAML = """
mappings:
  - idp_group: noc
    role: reader
    groups: [web, app]
  - idp_group: sre
    role: operator
    groups: [web]
    actions: [service-restart]
  - idp_group: infra-admins
    role: admin
    groups: ["*"]
    actions: ["*"]
"""


def _b64(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class FakeIdp:
    """Provedor OIDC mínimo: discovery, JWKS, token (com PKCE) e userinfo."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.codes: dict[str, dict[str, Any]] = {}
        self.claims: dict[str, Any] = {}  # o que o próximo login devolve
        self.userinfo: dict[str, Any] | None = None
        self.tamper: dict[str, Any] = {}  # sobrescreve claims depois do padrão (testes de recusa)
        self.headers: dict[str, Any] = {}
        self.sign_key: Any = None  # outra chave: assinatura inválida
        self.meta_issuer = ISSUER
        self.down = False
        self.jwks_hits = 0

    def login(self, sub: str = "u-1", **claims: Any) -> None:
        self.claims = {"sub": sub, "preferred_username": "ana", "groups": ["noc"], **claims}

    def authorize(self, url: str) -> str:
        """O que o navegador faria no provedor: devolve a URL de retorno com code e state."""
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert q["response_type"] == "code" and q["client_id"] == CLIENT
        assert q["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(16)
        self.codes[code] = q
        return f"/api/auth/sso/callback?code={code}&state={q['state']}"

    def id_token(self, q: dict[str, Any]) -> str:
        now = int(time.time())
        body = {
            "iss": ISSUER,
            "aud": CLIENT,
            "iat": now,
            "exp": now + 300,
            "nonce": q["nonce"],
            **self.claims,
            **self.tamper,
        }
        body = {k: v for k, v in body.items() if v is not None}
        headers = {"kid": self.kid, **self.headers}
        alg = headers.pop("alg", "RS256")
        if alg == "HS256":
            return jwt.encode(body, "segredo-do-cliente-de-teste-123456", "HS256", headers)
        return jwt.encode(body, self.sign_key or self.key, alg, headers)

    def handler(self, req: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("fora do ar")
        path = req.url.path
        if path.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "issuer": self.meta_issuer,
                    "authorization_endpoint": ISSUER + "/auth",
                    "token_endpoint": ISSUER + "/token",
                    "jwks_uri": ISSUER + "/certs",
                    "userinfo_endpoint": ISSUER + "/userinfo",
                },
            )
        if path.endswith("/certs"):
            self.jwks_hits += 1
            pub = self.key.public_key().public_numbers()
            jwk = {"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256"}
            return httpx.Response(200, json={"keys": [{**jwk, "n": _b64(pub.n), "e": _b64(pub.e)}]})
        if path.endswith("/token"):
            assert req.headers["authorization"].startswith("Basic ")
            form = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
            q = self.codes.pop(form.get("code", ""), None)
            if q is None or form["redirect_uri"] != q["redirect_uri"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            if base64.urlsafe_b64encode(digest).rstrip(b"=").decode() != q["code_challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant"})  # PKCE
            return httpx.Response(
                200, json={"id_token": self.id_token(q), "access_token": "at-" + q["nonce"]}
            )
        if path.endswith("/userinfo"):
            return httpx.Response(200, json=self.userinfo or {"sub": self.claims["sub"]})
        return httpx.Response(404)


def _settings(tmp_path: Path, **sso: Any) -> Settings:
    creds = tmp_path / "credentials.yaml"
    creds.write_text("credentials:\n  linux-padrao: {type: ssh_key, username: u, key_file: /x}\n")
    secret = tmp_path / "oidc.secret"
    secret.write_text("segredo-do-cliente-de-teste-123456\n")
    mappings = tmp_path / "sso.yaml"
    mappings.write_text(SSO_YAML)
    local_login = sso.pop("local_login", "all")
    return Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=creds,
        public_url="https://painel.exemplo.com",
        local_login=local_login,
        sso=SsoSettings(
            issuer=ISSUER,
            client_id=CLIENT,
            client_secret_file=secret,
            mappings_path=mappings,
            name="Keycloak",
            **sso,
        ),
    )


@pytest.fixture
def idp() -> FakeIdp:
    fake = FakeIdp()
    fake.login()
    return fake


def _state(tmp_path: Path, idp: FakeIdp, **sso: Any) -> AppState:
    settings = _settings(tmp_path, **sso)
    settings.validate()
    return build_state(settings, sso_transport=httpx.MockTransport(idp.handler))


@pytest.fixture
def state(tmp_path: Path, idp: FakeIdp) -> Iterator[AppState]:
    st = _state(tmp_path, idp)
    yield st
    st.db.close()


@pytest.fixture
def client(state: AppState) -> Iterator[TestClient]:
    with TestClient(create_app(state=state), base_url=BASE) as c:
        yield c


def _sso(client: TestClient, idp: FakeIdp, follow: bool = True) -> httpx.Response:
    """Login completo pelo provedor falso; devolve a resposta do retorno."""
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    assert r.status_code == 303, r.text
    assert "samesite=lax" in r.headers["set-cookie"].lower()
    back = idp.authorize(r.headers["location"])
    return client.get(back, follow_redirects=False)


def _error(r: httpx.Response) -> str | None:
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]
    target = r.text.split("url=", 1)[1].split('"', 1)[0]
    return parse_qs(urlsplit(target).query).get("sso", [None])[0]


def _audit(state: AppState, event: str) -> list[dict[str, Any]]:
    lines = state.settings.audit_path.read_text(encoding="utf-8").splitlines()
    return [r for r in map(json.loads, lines) if r["event"] == event]


# --- sso.yaml ---------------------------------------------------------------------------


def test_mapeamento_maior_papel_e_uniao(tmp_path: Path) -> None:
    f = tmp_path / "sso.yaml"
    f.write_text(SSO_YAML)
    m = load_mappings(f)
    assert m.resolve(["outro"]) is None  # ninguém entra por padrão
    g = m.resolve(["noc", "sre"])
    assert g is not None
    assert g.role is Role.OPERATOR and g.groups == ["app", "web"]
    assert g.actions == ["service-restart"]
    m.check({"web", "app", "db"}, {"service-restart"})
    with pytest.raises(SsoError, match="grupo 'app'"):
        m.check({"web"}, None)
    with pytest.raises(SsoError, match="ação"):
        m.check({"web", "app"}, set())


def test_mapeamento_invalido(tmp_path: Path) -> None:
    f = tmp_path / "sso.yaml"
    f.write_text("mappings:\n  - idp_group: tv\n    role: display\n")
    with pytest.raises(SsoError):
        load_mappings(f)  # tela (TV) não entra por SSO
    f.write_text("mappings: []\n")
    with pytest.raises(SsoError):
        load_mappings(f)
    with pytest.raises(SsoError, match="ler"):
        load_mappings(tmp_path / "nao-existe.yaml")


def test_sso_yaml_com_grupo_inexistente_derruba_o_boot(tmp_path: Path, idp: FakeIdp) -> None:
    settings = _settings(tmp_path)
    assert settings.sso.mappings_path is not None
    settings.sso.mappings_path.write_text(
        "mappings:\n  - {idp_group: x, role: reader, groups: [nao-existe]}\n"
    )
    with pytest.raises(ConfigError, match="nao-existe"):
        build_state(settings, sso_transport=httpx.MockTransport(idp.handler))


# --- configuração -----------------------------------------------------------------------


def test_config_do_sso(tmp_path: Path) -> None:
    ok = _settings(tmp_path)
    ok.validate()
    bad = [
        replace(ok.sso, issuer="http://idp.exemplo.com"),
        replace(ok.sso, client_id=""),
        replace(ok.sso, client_secret_file=None),
        replace(ok.sso, mappings_path=None),
        replace(ok.sso, redirect_url="http://painel.exemplo.com/cb"),
        replace(ok.sso, mfa="nenhum"),
        replace(ok.sso, mfa="idp", mfa_amr=frozenset(), mfa_acr=frozenset()),
        replace(ok.sso, scopes="profile email"),
        replace(ok.sso, groups_claim="grupos com espaço"),
    ]
    for sso in bad:
        with pytest.raises(ConfigError):
            replace(ok, sso=sso).validate()
    replace(ok.sso, issuer="http://localhost:8099/realms/x")  # localhost: demo
    with pytest.raises(ConfigError, match="admin-only"):
        replace(ok, sso=SsoSettings(), local_login="admin-only").validate()
    with pytest.raises(ConfigError):
        replace(ok, local_login="ninguem").validate()


def test_config_pelo_ambiente(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ok = _settings(tmp_path)
    for k, v in {
        "OBSMAP_DATA_DIR": str(tmp_path / "data"),
        "OBSMAP_PUBLIC_URL": "https://painel.exemplo.com",
        "OBSMAP_OIDC_ISSUER": ISSUER + "/",
        "OBSMAP_OIDC_CLIENT_ID": CLIENT,
        "OBSMAP_OIDC_CLIENT_SECRET_FILE": str(ok.sso.client_secret_file),
        "OBSMAP_SSO_MAPPINGS": str(ok.sso.mappings_path),
        "OBSMAP_OIDC_NAME": "Entra ID",
        "OBSMAP_OIDC_MFA": "idp",
        "OBSMAP_OIDC_MFA_ACR": "urn:exemplo:mfa",
        "OBSMAP_LOCAL_LOGIN": "admin-only",
    }.items():
        monkeypatch.setenv(k, v)
    s = load_settings()
    assert s.sso.issuer == ISSUER  # sem a barra final: o iss do token não tem
    assert s.sso.name == "Entra ID" and s.sso.mfa == "idp"
    assert s.sso.mfa_acr == frozenset({"urn:exemplo:mfa"})
    assert s.local_login == "admin-only"


def test_nome_de_usuario_da_claim() -> None:
    assert username_from("Ana.Silva@Exemplo.com") == "ana.silva"
    assert username_from("joão da silva") == "jo-o-da-silva"
    assert username_from("@") is None
    assert username_from("x") is None  # curto demais


# --- id_token ---------------------------------------------------------------------------


async def _validate(idp: FakeIdp, tmp_path: Path, nonce: str = "n-1") -> dict[str, Any]:
    sso = _settings(tmp_path).sso
    http = httpx.AsyncClient(transport=httpx.MockTransport(idp.handler))
    client = OidcClient(sso, "https://painel.exemplo.com/api/auth/sso/callback", http)
    try:
        return await client.validate(idp.id_token({"nonce": "n-1"}), nonce)
    finally:
        await client.aclose()


async def test_id_token_valido(idp: FakeIdp, tmp_path: Path) -> None:
    claims = await _validate(idp, tmp_path)
    assert claims["sub"] == "u-1" and claims["groups"] == ["noc"]


@pytest.mark.parametrize(
    ("mexe", "msg"),
    [
        ({"tamper": {"iss": "https://outro.exemplo.com"}}, "InvalidIssuer"),
        ({"tamper": {"aud": "outro-cliente"}}, "InvalidAudience"),
        ({"tamper": {"exp": int(time.time()) - 3600}}, "ExpiredSignature"),
        ({"tamper": {"sub": None}}, "MissingRequiredClaim"),
        ({"tamper": {"aud": [CLIENT, "outro"], "azp": "outro"}}, "azp"),
        ({"headers": {"alg": "HS256"}}, "algoritmo"),
        ({"headers": {"kid": "desconhecida"}}, "chave desconhecida"),
        ({"sign_key": rsa.generate_private_key(public_exponent=65537, key_size=2048)}, "Signature"),
    ],
)
async def test_id_token_recusado(
    idp: FakeIdp, tmp_path: Path, mexe: dict[str, Any], msg: str
) -> None:
    for k, v in mexe.items():
        setattr(idp, k, v)
    with pytest.raises(OidcError, match=msg):
        await _validate(idp, tmp_path)


async def test_id_token_alg_none_recusado(idp: FakeIdp, tmp_path: Path) -> None:
    good = idp.id_token({"nonce": "n-1"})
    head = base64.urlsafe_b64encode(b'{"alg":"none","kid":"k1"}').rstrip(b"=").decode()
    forged = head + "." + good.split(".")[1] + "."
    sso = _settings(tmp_path).sso
    http = httpx.AsyncClient(transport=httpx.MockTransport(idp.handler))
    client = OidcClient(sso, "https://painel.exemplo.com/cb", http)
    with pytest.raises(OidcError, match="algoritmo"):
        await client.validate(forged, "n-1")
    await client.aclose()


async def test_nonce_errado(idp: FakeIdp, tmp_path: Path) -> None:
    with pytest.raises(OidcError, match="nonce"):
        await _validate(idp, tmp_path, nonce="outro")


async def test_issuer_da_configuracao_precisa_bater(idp: FakeIdp, tmp_path: Path) -> None:
    idp.meta_issuer = "https://impostor.exemplo.com"
    with pytest.raises(OidcError, match="issuer"):
        await _validate(idp, tmp_path)


# --- fluxo pelas rotas ------------------------------------------------------------------


def test_leitor_entra_pelo_sso(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    info = client.get("/api/auth/sso").json()
    assert info["enabled"] and info["name"] == "Keycloak" and info["local_login"] == "all"
    r = _sso(client, idp)
    assert _error(r) is None
    assert 'content="0;url=/"' in r.text and r.headers["referrer-policy"] == "no-referrer"
    cookies = r.headers.get_list("set-cookie")
    session = next(c for c in cookies if c.startswith(COOKIE_NAME)).lower()
    assert "samesite=strict" in session and "httponly" in session and "secure" in session
    assert any(c.startswith(SSO_COOKIE) and "max-age=0" in c.lower() for c in cookies)
    me = client.get("/api/auth/me").json()
    assert me["username"] == "ana" and me["role"] == "reader" and me["next"] is None
    user = state.users.get_by_username("ana")
    assert user is not None and user.sso and user.groups == {"web", "app"}
    (ev,) = _audit(state, "auth.login")
    assert ev["data"]["method"] == "oidc" and ev["data"]["created"] is True
    assert ev["data"]["sub"] == "u-1"
    assert "at-" not in state.settings.audit_path.read_text()  # token não vai para a auditoria


def test_operador_no_modo_totp_cadastra_o_totp_do_painel(
    client: TestClient, state: AppState, idp: FakeIdp
) -> None:
    idp.login(groups=["sre"], amr=["mfa"])
    assert _error(_sso(client, idp)) is None
    me = client.get("/api/auth/me").json()
    assert me["role"] == "operator" and me["mfa_ok"] is False and me["next"] == "enroll"
    assert client.get("/api/runs").status_code in (401, 403)  # sem MFA, não opera
    assert _audit(state, "auth.sso_ok") and not _audit(state, "auth.login")
    csrf = {"X-CSRF-Token": me["csrf"]}
    secret = client.post("/api/auth/totp/setup", headers=csrf).json()["secret"]
    r = client.post("/api/auth/totp/confirm", json={"code": pyotp.TOTP(secret).now()}, headers=csrf)
    assert r.status_code == 200 and r.json()["mfa_ok"] is True


def test_modo_idp_exige_prova_de_mfa(tmp_path: Path, idp: FakeIdp) -> None:
    st = _state(tmp_path, idp, mfa="idp")
    with TestClient(create_app(state=st), base_url=BASE) as c:
        idp.login(groups=["sre"], amr=["pwd"])
        assert _error(_sso(c, idp)) == "mfa"
        assert st.users.get_by_username("ana") is None
        idp.login(groups=["sre"], amr=["pwd", "otp"])
        assert _error(_sso(c, idp)) is None
        me = c.get("/api/auth/me").json()
        assert me["mfa_ok"] is True and me["next"] is None
        (ev,) = _audit(st, "auth.login")
        assert ev["data"]["mfa"] == "idp"
    st.db.close()


def test_sem_grupo_liberado_nao_entra(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    idp.login(groups=["financeiro"])
    assert _error(_sso(client, idp)) == "sem_permissao"
    assert state.users.get_by_username("ana") is None
    assert client.get("/api/auth/me").status_code == 401
    (ev,) = _audit(state, "auth.sso_denied")
    assert ev["data"]["code"] == "sem_permissao"


def test_saiu_do_grupo_perde_as_sessoes(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    _sso(client, idp)
    other = TestClient(create_app(state=state), base_url=BASE)
    _sso(other, idp)
    assert other.get("/api/auth/me").status_code == 200
    idp.login(groups=[])
    assert _error(_sso(client, idp)) == "sem_permissao"
    assert other.get("/api/auth/me").status_code == 401  # sessão aberta em outro lugar caiu


def test_papel_e_grupos_seguem_o_provedor(
    client: TestClient, state: AppState, idp: FakeIdp
) -> None:
    _sso(client, idp)
    idp.login(groups=["noc", "infra-admins"])
    other = TestClient(create_app(state=state), base_url=BASE)
    _sso(other, idp)
    user = state.users.get_by_username("ana")
    assert user is not None and user.role is Role.ADMIN and "*" in user.groups
    assert client.get("/api/auth/me").status_code == 401  # mudou o papel: sessões antigas caem


def test_identidade_e_o_sub_nao_o_nome(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    _sso(client, idp)
    idp.login(sub="u-2")  # outra pessoa no provedor com o mesmo preferred_username
    assert _error(_sso(client, idp)) == "conflito"
    idp.login(preferred_username="ana.nova")  # mesmo sub, nome novo: continua sendo "ana"
    assert _error(_sso(client, idp)) is None
    assert client.get("/api/auth/me").json()["username"] == "ana"


def test_nao_toma_conta_local_com_o_mesmo_nome(
    client: TestClient, state: AppState, idp: FakeIdp
) -> None:
    state.users.create("ana", SENHA, Role.ADMIN)
    assert _error(_sso(client, idp)) == "conflito"
    assert client.get("/api/auth/me").status_code == 401


def test_conta_desativada(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    _sso(client, idp)
    user = state.users.get_by_username("ana")
    assert user is not None
    state.users.set_disabled(user.id, True)
    assert _error(_sso(client, idp)) == "desativado"


def test_grupos_pelo_userinfo(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    idp.claims = {"sub": "u-1", "preferred_username": "ana"}  # sem groups no id_token
    idp.userinfo = {"sub": "u-1", "groups": ["sre"]}
    _sso(client, idp)
    assert client.get("/api/auth/me").json()["role"] == "operator"
    idp.userinfo = {"sub": "u-outro", "groups": ["infra-admins"]}
    assert _error(_sso(client, idp)) == "invalido"


def test_state_e_de_uso_unico(client: TestClient, idp: FakeIdp) -> None:
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    back = idp.authorize(r.headers["location"])
    assert _error(client.get(back, follow_redirects=False)) is None
    assert _error(client.get(back, follow_redirects=False)) == "expirado"


def test_retorno_sem_o_cookie_do_navegador_e_recusado(
    client: TestClient, state: AppState, idp: FakeIdp
) -> None:
    """Login CSRF: o atacante começa o login e manda o link de retorno para a vítima."""
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    back = idp.authorize(r.headers["location"])
    vitima = TestClient(create_app(state=state), base_url=BASE)
    assert _error(vitima.get(back, follow_redirects=False)) == "invalido"
    assert vitima.get("/api/auth/me").status_code == 401


def test_tentativa_expira(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    back = idp.authorize(r.headers["location"])
    state.db.execute("UPDATE sso_logins SET created_at = created_at - 601")
    assert _error(client.get(back, follow_redirects=False)) == "expirado"


def test_cancelado_no_provedor(client: TestClient, idp: FakeIdp) -> None:
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    st = parse_qs(urlsplit(r.headers["location"]).query)["state"][0]
    back = f"/api/auth/sso/callback?error=access_denied&state={st}"
    assert _error(client.get(back, follow_redirects=False)) == "cancelado"


def test_pkce_errado_nao_troca_o_codigo(client: TestClient, idp: FakeIdp) -> None:
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    back = idp.authorize(r.headers["location"])
    code = parse_qs(urlsplit(back).query)["code"][0]
    idp.codes[code]["code_challenge"] = "outro"
    assert _error(client.get(back, follow_redirects=False)) == "invalido"


def test_provedor_fora_do_ar(client: TestClient, idp: FakeIdp) -> None:
    idp.down = True
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/?sso=indisponivel"


def test_rate_limit_do_sso(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    for _ in range(state.limiter.max_per_ip):
        client.get("/api/auth/sso/callback?state=x&code=y", follow_redirects=False)
    r = client.get("/api/auth/sso/start", follow_redirects=False)
    assert r.headers["location"] == "/?sso=muitas_tentativas"


def test_sso_desligado(tmp_path: Path) -> None:
    settings = replace(_settings(tmp_path), sso=SsoSettings())
    st = build_state(settings)
    with TestClient(create_app(state=st), base_url=BASE) as c:
        assert c.get("/api/auth/sso").json()["enabled"] is False
        assert c.get("/api/auth/sso/start", follow_redirects=False).status_code == 404
    st.db.close()


# --- senha, admin-only e aba de usuários ------------------------------------------------


def test_conta_do_sso_nao_entra_com_senha(
    client: TestClient, state: AppState, idp: FakeIdp
) -> None:
    _sso(client, idp)
    user = state.users.get_by_username("ana")
    assert user is not None
    state.users.set_password(user.id, SENHA)  # mesmo que alguém defina uma senha
    r = client.post("/api/auth/login", json={"username": "ana", "password": SENHA})
    assert r.status_code == 401


def test_admin_only(tmp_path: Path, idp: FakeIdp) -> None:
    st = _state(tmp_path, idp, local_login="admin-only")
    st.users.create("leitor", SENHA, Role.READER)
    st.users.create("tv", SENHA, Role.DISPLAY)
    st.users.create("chefe", SENHA, Role.ADMIN)
    with TestClient(create_app(state=st), base_url=BASE) as c:
        assert c.get("/api/auth/sso").json()["local_login"] == "admin-only"
        r = c.post("/api/auth/login", json={"username": "leitor", "password": SENHA})
        assert r.status_code == 401 and r.json()["detail"] == "usuário ou senha inválidos"
        for name in ("tv", "chefe"):
            r = c.post("/api/auth/login", json={"username": name, "password": SENHA})
            assert r.status_code == 200
    st.db.close()


def _admin(client: TestClient, state: AppState) -> dict[str, str]:
    user = state.users.create("chefe", SENHA, Role.ADMIN)
    secret = pyotp.random_base32()
    state.users.set_pending_totp(user.id, secret)
    state.users.enable_totp(user.id, 0)
    r = client.post("/api/auth/login", json={"username": "chefe", "password": SENHA})
    r = client.post(
        "/api/auth/totp",
        json={"code": pyotp.TOTP(secret).now()},
        headers={"X-CSRF-Token": r.json()["csrf"]},
    )
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf"]}


def test_aba_usuarios_com_conta_do_sso(client: TestClient, state: AppState, idp: FakeIdp) -> None:
    idp.login(groups=["sre"])
    other = TestClient(create_app(state=state), base_url=BASE)
    _sso(other, idp)
    user = state.users.get_by_username("ana")
    assert user is not None
    csrf = _admin(client, state)
    view = next(u for u in client.get("/api/admin/users").json() if u["username"] == "ana")
    assert view["sso"] is True
    r = client.patch(f"/api/admin/users/{user.id}", json={"role": "admin"}, headers=csrf)
    assert r.status_code == 409
    r = client.patch(f"/api/admin/users/{user.id}", json={"groups": ["db"]}, headers=csrf)
    assert r.status_code == 409
    r = client.patch(f"/api/admin/users/{user.id}", json={"disabled": True}, headers=csrf)
    assert r.status_code == 200  # desativar continua valendo
    client.patch(f"/api/admin/users/{user.id}", json={"disabled": False}, headers=csrf)
    # reset de acesso de conta SSO: só o TOTP do painel, sem convite nem senha
    state.users.set_pending_totp(user.id, pyotp.random_base32())
    state.users.enable_totp(user.id, 0)
    r = client.post(f"/api/admin/users/{user.id}/invite", headers=csrf)
    assert r.status_code == 200 and "invite" not in r.json()
    reloaded = state.users.get(user.id)
    assert reloaded is not None and not reloaded.totp_enabled and reloaded.self_enroll
    assert _audit(state, "admin.sso_mfa_reset")


def test_admin_only_nao_cria_leitor_local(tmp_path: Path, idp: FakeIdp) -> None:
    st = _state(tmp_path, idp, local_login="admin-only")
    with TestClient(create_app(state=st), base_url=BASE) as c:
        csrf = _admin(c, st)
        r = c.post("/api/admin/users", json={"username": "leitor", "role": "reader"}, headers=csrf)
        assert r.status_code == 400
        r = c.post("/api/admin/users", json={"username": "tv", "role": "display"}, headers=csrf)
        assert r.status_code == 201
    st.db.close()


# --- banco ------------------------------------------------------------------------------


def test_migracao_de_banco_antigo(tmp_path: Path) -> None:
    import sqlite3

    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,"
        " password_hash TEXT NOT NULL, role TEXT NOT NULL, totp_secret TEXT,"
        " totp_enabled INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0,"
        " disabled INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL,"
        " self_enroll INTEGER NOT NULL DEFAULT 1);"
        "INSERT INTO users (username, password_hash, role, created_at)"
        " VALUES ('velho', 'x', 'reader', 0);"
    )
    con.commit()
    con.close()
    db = Database(path)
    cols = {r["name"] for r in db.query("PRAGMA table_info(users)")}
    assert {"sso_issuer", "sso_subject"} <= cols
    row = db.one("SELECT username FROM users")
    assert row is not None and row["username"] == "velho"
    db.close()
