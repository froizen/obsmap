"""Login por SSO, de ponta a ponta: início (state, nonce, PKCE) e retorno (conferências,
conta, papel e MFA). As rotas em web/routes_auth.py só cuidam de cookie e resposta.

Cada tentativa fica no banco por 10 minutos, para uso único, ligada ao navegador que a
começou por um cookie próprio (sem ele, um link de retorno forjado não loga a vítima na conta
de outra pessoa). O provedor só é chamado no servidor; o navegador nunca vê token.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from obsmap.config import SsoSettings
from obsmap.db import Database
from obsmap.security.oidc import OidcClient, OidcError, amr_values, claim_strings, pkce_pair
from obsmap.security.sessions import SessionStore
from obsmap.security.sso import SsoMappings
from obsmap.security.users import USERNAME_RE, User, UserError, UserStore

PENDING_TTL_S = 600
MAX_PENDING_PER_IP = 20
MAX_PENDING = 2000

# Mensagens para a tela de login (o detalhe técnico fica no log e na auditoria).
MESSAGES = {
    "expirado": "O login por SSO expirou ou já foi usado. Tente de novo.",
    "invalido": "O provedor de identidade devolveu uma resposta inválida. Tente de novo.",
    "cancelado": "O login foi cancelado no provedor de identidade.",
    "indisponivel": "O provedor de identidade não respondeu. Tente de novo em instantes.",
    "sem_permissao": "Sua conta no provedor não tem acesso a este painel (nenhum grupo liberado).",
    "mfa": (
        "Este painel exige MFA no provedor de identidade, e o login não comprovou um segundo fator."
    ),
    "conflito": "Já existe uma conta local com o seu nome. Peça ao admin para resolver.",
    "nome_invalido": "O provedor não informou um nome de usuário utilizável.",
    "desativado": "Sua conta neste painel está desativada.",
    "muitas_tentativas": "Muitas tentativas de login. Aguarde alguns minutos.",
}


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def username_from(raw: str) -> str | None:
    """Nome do painel a partir da claim: minúsculas, parte antes do @, só [a-z0-9._-]."""
    name = raw.strip().lower().split("@", 1)[0]
    name = re.sub(r"[^a-z0-9._-]+", "-", name).strip("-._")[:32]
    return name if USERNAME_RE.match(name) else None


@dataclass(frozen=True)
class SsoResult:
    user: User
    mfa_ok: bool  # False: falta o TOTP do painel (modo totp, operador/admin)
    created: bool
    issuer: str
    subject: str
    amr: list[str]


class SsoService:
    def __init__(
        self,
        sso: SsoSettings,
        db: Database,
        users: UserStore,
        sessions: SessionStore,
        mappings: SsoMappings,
        client: OidcClient,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.sso = sso
        self.db = db
        self.users = users
        self.sessions = sessions
        self.mappings = mappings
        self.client = client
        self._clock = clock

    # --- início ----------------------------------------------------------------------

    async def start(self, ip: str) -> tuple[str, str]:
        """(URL do provedor, vínculo para o cookie do navegador)."""
        now = self._clock()
        self.db.execute("DELETE FROM sso_logins WHERE created_at < ?", (now - PENDING_TTL_S,))
        mine = self.db.one("SELECT COUNT(*) AS n FROM sso_logins WHERE ip = ?", (ip,))
        total = self.db.one("SELECT COUNT(*) AS n FROM sso_logins")
        if (mine and mine["n"] >= MAX_PENDING_PER_IP) or (total and total["n"] >= MAX_PENDING):
            raise OidcError("muitas_tentativas", "limite de logins por SSO em andamento")
        state, binding, nonce = (secrets.token_urlsafe(32) for _ in range(3))
        verifier, challenge = pkce_pair()
        url = await self.client.authorize_url(state, nonce, challenge)
        self.db.execute(
            "INSERT INTO sso_logins (state_hash, binding_hash, nonce, verifier, ip, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (_hash(state), _hash(binding), nonce, verifier, ip, now),
        )
        return url, binding

    # --- retorno ---------------------------------------------------------------------

    def _take(self, state: str) -> Any:
        """Tira a tentativa do banco (uso único), esteja ela válida ou não."""
        with self.db.tx() as c:
            row = c.execute(
                "SELECT * FROM sso_logins WHERE state_hash = ?", (_hash(state),)
            ).fetchone()
            if row is not None:
                c.execute("DELETE FROM sso_logins WHERE state_hash = ?", (_hash(state),))
        return row

    async def finish(
        self, state: str, code: str, binding: str | None, error: str | None
    ) -> SsoResult:
        row = self._take(state) if state else None
        if row is None or self._clock() - float(row["created_at"]) > PENDING_TTL_S:
            raise OidcError("expirado", "state desconhecido, já usado ou expirado")
        if not binding or not hmac.compare_digest(_hash(binding), row["binding_hash"]):
            raise OidcError("invalido", "o retorno não veio do navegador que começou o login")
        if error:
            raise OidcError("cancelado", f"provedor devolveu erro: {error[:100]}")
        if not code:
            raise OidcError("invalido", "retorno sem código")

        tokens = await self.client.exchange(code, row["verifier"])
        claims = await self.client.validate(tokens["id_token"], row["nonce"])
        issuer, subject = str(claims["iss"]), str(claims["sub"])
        missing = [c for c in (self.sso.groups_claim, self.sso.username_claim) if c not in claims]
        access = tokens.get("access_token")
        if missing and isinstance(access, str):
            extra = await self.client.userinfo(access, subject)
            claims = {**{k: v for k, v in extra.items() if k in missing}, **claims}

        grant = self.mappings.resolve(claim_strings(claims, self.sso.groups_claim))
        existing = self.users.get_by_sso(issuer, subject)
        if grant is None:
            if existing is not None:
                self.sessions.revoke_all(existing.id)  # saiu dos grupos liberados
            raise OidcError("sem_permissao", "nenhum grupo do provedor casa com o sso.yaml")
        amr = amr_values(claims)
        mfa_ok = not grant.role.requires_mfa
        if grant.role.requires_mfa and self.sso.mfa == "idp":
            acr = claims.get("acr")
            proved = bool(set(amr) & self.sso.mfa_amr) or (
                isinstance(acr, str) and acr in self.sso.mfa_acr
            )
            if not proved:
                raise OidcError("mfa", f"sem prova de MFA no token (amr={amr}, acr={acr})")
            mfa_ok = True

        created = False
        if existing is None:
            raw_name = claims.get(self.sso.username_claim)
            name = username_from(raw_name) if isinstance(raw_name, str) else None
            if name is None:
                raise OidcError(
                    "nome_invalido", f"claim {self.sso.username_claim} ausente/inválida"
                )
            if self.users.get_by_username(name) is not None:
                # nunca junta com conta existente pelo nome: seria tomar a conta de alguém
                raise OidcError("conflito", f"já existe conta com o nome {name}")
            try:
                user = self.users.create_sso(
                    name, issuer, subject, grant.role, grant.groups, grant.actions
                )
            except UserError as exc:
                raise OidcError("conflito", str(exc)) from None
            created = True
        else:
            if existing.disabled:
                raise OidcError("desativado", "conta desativada no painel")
            if existing.role is not grant.role:
                self.sessions.revoke_all(existing.id)  # papel mudou no provedor
            self.users.sync_sso(existing.id, grant.role, grant.groups, grant.actions)
            reloaded = self.users.get(existing.id)
            assert reloaded is not None
            user = reloaded
        return SsoResult(user, mfa_ok, created, issuer, subject, amr)
