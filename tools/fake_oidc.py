"""Provedor de identidade (OpenID Connect) FALSO, para testar o login por SSO localmente.

    python tools/fake_oidc.py            # http://127.0.0.1:9096

No obsmap.env (ver examples/obsmap.env.local):

    OBSMAP_OIDC_ISSUER=http://127.0.0.1:9096
    OBSMAP_OIDC_CLIENT_ID=obsmap
    OBSMAP_OIDC_CLIENT_SECRET_FILE=tools/fake-oidc.secret
    OBSMAP_SSO_MAPPINGS=examples/sso.yaml
    OBSMAP_OIDC_NAME=Provedor falso

A tela de "login" do provedor só pede para escolher uma pessoa (sem senha) e se ela passou
por um segundo fator. Cada pessoa está em grupos diferentes, e o examples/sso.yaml diz que
papel cada grupo ganha no painel. A chave de assinatura é gerada a cada início.

Faz o que o obsmap confere: discovery, JWKS, código de uso único com PKCE S256,
client_secret_basic, redirect_uri igual ao do início, nonce no id_token, userinfo.
Precisa do Python do obsmap (.venv), por causa do PyJWT e da cryptography. Não use em produção.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import html
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

HERE = Path(__file__).parent
PORT = 9096
CLIENT_ID = "obsmap"
SECRET_FILE = HERE / "fake-oidc.secret"
CODE_TTL_S = 60

# Pessoas do provedor falso (inventário fictício: nenhum dado real).
PEOPLE: dict[str, dict[str, Any]] = {
    "ana": {"name": "Ana Leitora", "email": "ana@exemplo.com", "groups": ["noc"]},
    "bruno": {"name": "Bruno Operador", "email": "bruno@exemplo.com", "groups": ["sre"]},
    "carla": {"name": "Carla Admin", "email": "carla@exemplo.com", "groups": ["infra-admins"]},
    "diego": {"name": "Diego Financeiro", "email": "diego@exemplo.com", "groups": ["financeiro"]},
}
GROUP_HINT = {
    "noc": "leitor (grupos web e app)",
    "sre": "operador (grupo web, reiniciar serviço)",
    "infra-admins": "admin (tudo)",
    "financeiro": "nenhum grupo liberado: não entra",
}


def _b64(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class Provider:
    def __init__(self, issuer: str) -> None:
        self.issuer = issuer
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = secrets.token_hex(4)
        self.codes: dict[str, dict[str, Any]] = {}
        self.tokens: dict[str, str] = {}  # access_token -> pessoa
        self.lock = threading.Lock()

    def metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.issuer + "/auth",
            "token_endpoint": self.issuer + "/token",
            "jwks_uri": self.issuer + "/certs",
            "userinfo_endpoint": self.issuer + "/userinfo",
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        }

    def jwks(self) -> dict[str, Any]:
        pub = self.key.public_key().public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.kid,
                    "n": _b64(pub.n),
                    "e": _b64(pub.e),
                }
            ]
        }

    def claims(self, who: str) -> dict[str, Any]:
        p = PEOPLE[who]
        return {
            "sub": f"fake-{who}",
            "preferred_username": who,
            "name": p["name"],
            "email": p["email"],
            "groups": p["groups"],
        }

    def issue_code(self, who: str, mfa: bool, params: dict[str, str]) -> str:
        code = secrets.token_urlsafe(24)
        with self.lock:
            now = time.time()
            self.codes = {k: v for k, v in self.codes.items() if v["at"] > now - CODE_TTL_S}
            self.codes[code] = {"who": who, "mfa": mfa, "at": now, **params}
        return code

    def redeem(self, form: dict[str, str]) -> dict[str, Any] | None:
        with self.lock:
            entry = self.codes.pop(form.get("code", ""), None)  # uso único
        if entry is None or time.time() - entry["at"] > CODE_TTL_S:
            return None
        if form.get("redirect_uri") != entry["redirect_uri"]:
            return None
        digest = hashlib.sha256(form.get("code_verifier", "").encode()).digest()
        challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        if not hmac.compare_digest(challenge, entry["code_challenge"]):
            return None
        now = int(time.time())
        body = {
            **self.claims(entry["who"]),
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 300,
            "nonce": entry["nonce"],
            "amr": ["pwd", "otp"] if entry["mfa"] else ["pwd"],
        }
        id_token = jwt.encode(body, self.key, "RS256", {"kid": self.kid})
        access = secrets.token_urlsafe(24)
        with self.lock:
            self.tokens[access] = entry["who"]
        return {"id_token": id_token, "access_token": access, "token_type": "Bearer"}


PAGE = """<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<title>Provedor falso</title><style>
body{{font:15px system-ui,sans-serif;background:#f4f4f5;display:grid;place-items:center;min-height:100vh;margin:0}}
form{{background:#fff;padding:28px 32px;border-radius:12px;box-shadow:0 4px 24px #0002;width:380px}}
h1{{font-size:19px;margin:0 0 4px}}p{{color:#666;font-size:13px;margin:0 0 18px}}
label{{display:block;padding:9px 10px;border:1px solid #ddd;border-radius:8px;margin:6px 0;cursor:pointer}}
small{{color:#666;display:block;margin-left:22px}}button{{margin-top:16px;width:100%;padding:10px;
border:0;border-radius:8px;background:#7c3aed;color:#fff;font-size:15px;cursor:pointer}}
.mfa{{border-style:dashed}}</style></head><body><form method="post" action="/auth">
<h1>Provedor de identidade FALSO</h1><p>Só para testes. Escolha quem está entrando.</p>
{people}<label class="mfa"><input type="checkbox" name="mfa" value="1" checked>
passou por segundo fator (amr=otp)</label>{hidden}<button type="submit">Entrar</button>
</form></body></html>"""


def login_page(params: dict[str, str]) -> str:
    people = "".join(
        f'<label><input type="radio" name="who" value="{who}"{" checked" if i == 0 else ""}> '
        f"{html.escape(p['name'])} <small>{html.escape(', '.join(p['groups']))}: "
        f"{html.escape(GROUP_HINT[p['groups'][0]])}</small></label>"
        for i, (who, p) in enumerate(PEOPLE.items())
    )
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{html.escape(v, quote=True)}">'
        for k, v in params.items()
    )
    return PAGE.format(people=people, hidden=hidden)


AUTH_PARAMS = ("client_id", "redirect_uri", "state", "nonce", "code_challenge")


class Handler(BaseHTTPRequestHandler):
    provider: Provider

    def _send(self, code: int, body: str | bytes, ctype: str = "application/json") -> None:
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code: int, body: Any) -> None:
        self._send(code, json.dumps(body))

    def _form(self) -> dict[str, str]:
        size = min(int(self.headers.get("Content-Length") or 0), 64_000)
        raw = self.rfile.read(size).decode()
        return {k: v[0] for k, v in parse_qs(raw).items()}

    def do_GET(self) -> None:
        url = urlsplit(self.path)
        p = self.provider
        if url.path == "/.well-known/openid-configuration":
            return self._json(200, p.metadata())
        if url.path == "/certs":
            return self._json(200, p.jwks())
        if url.path == "/userinfo":
            auth = self.headers.get("Authorization", "")
            who = p.tokens.get(auth.removeprefix("Bearer "))
            if who is None:
                return self._json(401, {"error": "invalid_token"})
            return self._json(200, p.claims(who))
        if url.path == "/auth":
            q = {k: v[0] for k, v in parse_qs(url.query).items()}
            if q.get("client_id") != CLIENT_ID or q.get("response_type") != "code":
                return self._send(400, "client_id ou response_type inválido", "text/plain")
            if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
                return self._send(400, "PKCE S256 obrigatório", "text/plain")
            if "openid" not in q.get("scope", "").split():
                return self._send(400, "scope sem openid", "text/plain")
            params = {k: q.get(k, "") for k in AUTH_PARAMS}
            return self._send(200, login_page(params), "text/html; charset=utf-8")
        return self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        url = urlsplit(self.path)
        p = self.provider
        form = self._form()
        if url.path == "/auth":
            who = form.get("who", "")
            if who not in PEOPLE or not form.get("redirect_uri"):
                return self._send(400, "pessoa ou redirect_uri inválido", "text/plain")
            params = {k: form.get(k, "") for k in AUTH_PARAMS}
            code = p.issue_code(who, form.get("mfa") == "1", params)
            target = (
                form["redirect_uri"] + "?" + urlencode({"code": code, "state": params["state"]})
            )
            self.send_response(303)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        if url.path == "/token":
            secret = SECRET_FILE.read_text(encoding="utf-8").strip()
            expected = "Basic " + base64.b64encode(f"{CLIENT_ID}:{secret}".encode()).decode()
            if not hmac.compare_digest(self.headers.get("Authorization", ""), expected):
                return self._json(401, {"error": "invalid_client"})
            if form.get("grant_type") != "authorization_code":
                return self._json(400, {"error": "unsupported_grant_type"})
            tokens = p.redeem(form)
            if tokens is None:
                return self._json(400, {"error": "invalid_grant"})
            return self._json(200, tokens)
        return self._json(404, {"error": "not_found"})

    def log_message(self, fmt: str, *args: Any) -> None:  # só o essencial no terminal
        if "/auth" in self.requestline or "/token" in self.requestline:
            print(f"oidc falso: {self.requestline.split(' ')[1].split('?')[0]}", flush=True)


def serve(host: str = "127.0.0.1", port: int = PORT) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), Handler)
    issuer = f"http://{host}:{server.server_address[1]}"
    Handler.provider = Provider(issuer)
    return server


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    server = serve(args.host, args.port)
    print(f"provedor OIDC falso em {Handler.provider.issuer} (Ctrl+C para sair)", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()


if __name__ == "__main__":
    main()
