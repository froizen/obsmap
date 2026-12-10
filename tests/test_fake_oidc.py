"""O provedor OIDC falso do tutorial conversa com o cliente OIDC real do obsmap."""

from __future__ import annotations

import importlib.util
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from obsmap.config import SsoSettings
from obsmap.security.oidc import OidcClient, OidcError, pkce_pair
from obsmap.security.sso import load_mappings

ROOT = Path(__file__).parent.parent
CALLBACK = "http://localhost:8000/api/auth/sso/callback"


@pytest.fixture
def fake() -> Iterator[Any]:
    spec = importlib.util.spec_from_file_location("fake_oidc", ROOT / "tools/fake_oidc.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fake_oidc"] = mod
    spec.loader.exec_module(mod)
    server = mod.serve("127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield mod
    server.shutdown()


def _client(fake: Any) -> OidcClient:
    sso = SsoSettings(
        issuer=fake.Handler.provider.issuer,
        client_id="obsmap",
        client_secret_file=ROOT / "tools/fake-oidc.secret",
        mappings_path=ROOT / "examples/sso.yaml",
    )
    return OidcClient(sso, CALLBACK)


async def _login(fake: Any, who: str, mfa: bool) -> tuple[OidcClient, dict[str, Any], str]:
    client = _client(fake)
    verifier, challenge = pkce_pair()
    url = await client.authorize_url("st-1", "nonce-1", challenge)
    async with httpx.AsyncClient() as browser:
        page = await browser.get(url)
        assert page.status_code == 200 and "Provedor de identidade FALSO" in page.text
        q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        form = {k: q[k] for k in ("client_id", "redirect_uri", "state", "nonce", "code_challenge")}
        r = await browser.post(
            url.split("?")[0], data={**form, "who": who, **({"mfa": "1"} if mfa else {})}
        )
    assert r.status_code == 303
    back = urlsplit(r.headers["location"])
    assert f"{back.scheme}://{back.netloc}{back.path}" == CALLBACK
    params = {k: v[0] for k, v in parse_qs(back.query).items()}
    assert params["state"] == "st-1"
    tokens = await client.exchange(params["code"], verifier)
    return client, tokens, params["code"]


async def test_login_completo_no_provedor_falso(fake: Any) -> None:
    client, tokens, code = await _login(fake, "bruno", mfa=True)
    claims = await client.validate(tokens["id_token"], "nonce-1")
    assert claims["preferred_username"] == "bruno" and claims["amr"] == ["pwd", "otp"]
    grant = load_mappings(ROOT / "examples/sso.yaml").resolve(claims["groups"])
    assert grant is not None and grant.role.value == "operator"
    info = await client.userinfo(tokens["access_token"], claims["sub"])
    assert info["groups"] == ["sre"]
    with pytest.raises(OidcError, match="recusada"):
        await client.exchange(code, "outro-verifier")  # código já usado
    await client.aclose()


async def test_sem_segundo_fator_e_pessoa_sem_grupo(fake: Any) -> None:
    client, tokens, _ = await _login(fake, "diego", mfa=False)
    claims = await client.validate(tokens["id_token"], "nonce-1")
    assert claims["amr"] == ["pwd"]
    assert load_mappings(ROOT / "examples/sso.yaml").resolve(claims["groups"]) is None
    await client.aclose()


async def test_pkce_errado_recusado(fake: Any) -> None:
    client = _client(fake)
    _, challenge = pkce_pair()
    url = await client.authorize_url("st", "n", challenge)
    q = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    form = {k: q[k] for k in ("client_id", "redirect_uri", "state", "nonce", "code_challenge")}
    async with httpx.AsyncClient() as browser:
        r = await browser.post(url.split("?")[0], data={**form, "who": "ana"})
    code = parse_qs(urlsplit(r.headers["location"]).query)["code"][0]
    with pytest.raises(OidcError, match="recusada"):
        await client.exchange(code, "verifier-que-nao-bate")
    await client.aclose()
