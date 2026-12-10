"""Cliente OpenID Connect: authorization code + PKCE, com tudo conferido no servidor.

- Configuração do provedor em `{issuer}/.well-known/openid-configuration`, por HTTPS com
  certificado verificado (http só em localhost, para a demo), sem seguir redirecionamento.
  O `issuer` devolvido tem que ser exatamente o configurado.
- `id_token`: assinatura com as chaves publicadas (JWKS) e só algoritmos assimétricos
  (nada de `none` nem HS256 com o segredo do cliente), `iss`, `aud` (e `azp` se houver mais
  de um público), `exp`/`iat` com 60 s de folga e o `nonce` desta tentativa.
- O token do provedor não é guardado: depois de conferido, só as claims usadas ficam.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlencode, urlsplit

import httpx
import jwt

from obsmap.config import LOOPBACK_HOSTS, SsoSettings

ALLOWED_ALGS = frozenset(
    {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
)
METADATA_TTL_S = 3600.0
JWKS_TTL_S = 3600.0
JWKS_REFRESH_MIN_S = 60.0  # chave nova (rotação): no máximo uma releitura por minuto
LEEWAY_S = 60
MAX_RESPONSE = 1_000_000


class OidcError(Exception):
    """Falha no login por SSO. `code` vai para a tela; `detail` só para o log e a auditoria."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def pkce_pair() -> tuple[str, str]:
    """(verifier, challenge S256)."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _url_ok(url: str) -> bool:
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return True
    return parts.scheme == "http" and (parts.hostname or "") in LOOPBACK_HOSTS


class OidcClient:
    def __init__(
        self,
        sso: SsoSettings,
        redirect_url: str,
        http: httpx.AsyncClient | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sso = sso
        self.redirect_url = redirect_url
        self._http = http or httpx.AsyncClient(
            timeout=sso.timeout_s, follow_redirects=False, verify=True
        )
        self._clock = clock
        self._meta: dict[str, Any] | None = None
        self._meta_at = 0.0
        self._jwks: dict[str, Any] | None = None
        self._jwks_at = 0.0

    async def aclose(self) -> None:
        await self._http.aclose()

    def _secret(self) -> str:
        assert self.sso.client_secret_file is not None
        try:
            return self.sso.client_secret_file.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise OidcError(
                "indisponivel", f"segredo do cliente ilegível: {exc.strerror}"
            ) from None

    async def _json(self, resp: httpx.Response, what: str) -> dict[str, Any]:
        if resp.status_code != 200:
            raise OidcError("indisponivel", f"{what}: HTTP {resp.status_code}")
        if len(resp.content) > MAX_RESPONSE:
            raise OidcError("indisponivel", f"{what}: resposta grande demais")
        try:
            data = resp.json()
        except ValueError:
            raise OidcError("indisponivel", f"{what}: resposta não é JSON") from None
        if not isinstance(data, dict):
            raise OidcError("indisponivel", f"{what}: resposta inesperada")
        return data

    async def _get(self, url: str, what: str, **kw: Any) -> dict[str, Any]:
        try:
            resp = await self._http.get(url, **kw)
        except httpx.HTTPError as exc:
            raise OidcError("indisponivel", f"{what}: {type(exc).__name__}") from None
        return await self._json(resp, what)

    async def metadata(self) -> dict[str, Any]:
        now = self._clock()
        if self._meta is not None and now - self._meta_at < METADATA_TTL_S:
            return self._meta
        url = self.sso.issuer + "/.well-known/openid-configuration"
        meta = await self._get(url, "configuração do provedor")
        if meta.get("issuer") != self.sso.issuer:
            raise OidcError("indisponivel", "o issuer do provedor não bate com OBSMAP_OIDC_ISSUER")
        for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            value = meta.get(key)
            if not isinstance(value, str) or not _url_ok(value):
                raise OidcError("indisponivel", f"configuração do provedor sem {key} válido")
        userinfo = meta.get("userinfo_endpoint")
        if userinfo is not None and (not isinstance(userinfo, str) or not _url_ok(userinfo)):
            meta = {**meta, "userinfo_endpoint": None}
        self._meta, self._meta_at = meta, now
        return meta

    async def authorize_url(self, state: str, nonce: str, challenge: str) -> str:
        meta = await self.metadata()
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.sso.client_id,
                "redirect_uri": self.redirect_url,
                "scope": self.sso.scopes,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        endpoint = str(meta["authorization_endpoint"])
        return f"{endpoint}{'&' if '?' in endpoint else '?'}{query}"

    async def exchange(self, code: str, verifier: str) -> dict[str, Any]:
        """Troca o código pelos tokens (client_secret_basic, como manda a especificação)."""
        meta = await self.metadata()
        try:
            resp = await self._http.post(
                str(meta["token_endpoint"]),
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self.redirect_url,
                    "code_verifier": verifier,
                },
                auth=(self.sso.client_id, self._secret()),
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise OidcError("indisponivel", f"troca do código: {type(exc).__name__}") from None
        if resp.status_code in (400, 401):
            raise OidcError("invalido", f"troca do código recusada: HTTP {resp.status_code}")
        tokens = await self._json(resp, "troca do código")
        if not isinstance(tokens.get("id_token"), str):
            raise OidcError("invalido", "o provedor não devolveu id_token")
        return tokens

    async def _key(self, kid: str | None) -> Any:
        for force in (False, True):
            now = self._clock()
            stale = self._jwks is None or now - self._jwks_at >= JWKS_TTL_S
            if force:
                if now - self._jwks_at < JWKS_REFRESH_MIN_S:
                    break
                stale = True
            if stale:
                meta = await self.metadata()
                self._jwks = await self._get(str(meta["jwks_uri"]), "chaves do provedor")
                self._jwks_at = now
            assert self._jwks is not None
            try:
                keyset = jwt.PyJWKSet.from_dict(self._jwks)
            except jwt.PyJWTError:
                raise OidcError("indisponivel", "chaves do provedor inválidas") from None
            keys = [k for k in keyset.keys if k.public_key_use in (None, "sig")]
            match = [k for k in keys if k.key_id == kid] if kid else keys
            if len(match) == 1:
                return match[0]
        raise OidcError("invalido", "id_token assinado com chave desconhecida")

    async def validate(self, id_token: str, nonce: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError:
            raise OidcError("invalido", "id_token malformado") from None
        alg = header.get("alg")
        if alg not in ALLOWED_ALGS:
            raise OidcError("invalido", f"algoritmo não aceito no id_token: {alg}")
        key = await self._key(header.get("kid"))
        try:
            claims: dict[str, Any] = jwt.decode(
                id_token,
                key,
                algorithms=[str(alg)],
                audience=self.sso.client_id,
                issuer=self.sso.issuer,
                leeway=LEEWAY_S,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise OidcError("invalido", f"id_token recusado: {type(exc).__name__}") from None
        aud = claims.get("aud")
        if isinstance(aud, list) and len(aud) > 1 and claims.get("azp") != self.sso.client_id:
            raise OidcError("invalido", "id_token com vários públicos e azp diferente")
        got = claims.get("nonce")
        if not isinstance(got, str) or not hmac.compare_digest(got, nonce):
            raise OidcError("invalido", "nonce do id_token não confere")
        if not isinstance(claims.get("sub"), str) or not claims["sub"]:
            raise OidcError("invalido", "id_token sem sub")
        return claims

    async def userinfo(self, access_token: str, sub: str) -> dict[str, Any]:
        """Claims extras (ex.: grupos) quando o provedor não as põe no id_token."""
        meta = await self.metadata()
        url = meta.get("userinfo_endpoint")
        if not url:
            return {}
        data = await self._get(
            str(url), "userinfo", headers={"Authorization": f"Bearer {access_token}"}
        )
        if data.get("sub") != sub:
            raise OidcError("invalido", "userinfo de outro usuário (sub diferente)")
        return data


def amr_values(claims: dict[str, Any]) -> list[str]:
    amr = claims.get("amr")
    if isinstance(amr, str):
        return [amr]
    return [a for a in amr if isinstance(a, str)] if isinstance(amr, list) else []


def claim_strings(claims: dict[str, Any], name: str) -> list[str]:
    """Claim de lista de textos (ex.: grupos); aceita texto único e ignora o resto."""
    value = claims.get(name)
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)][:1000]
    return []


def redact(claims: dict[str, Any]) -> str:
    """Resumo para log (sem token): só as claims que importam para o diagnóstico."""
    keep = {k: claims.get(k) for k in ("iss", "sub", "aud", "amr", "acr") if k in claims}
    return json.dumps(keep, ensure_ascii=False)[:500]
