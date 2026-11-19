"""TOTP (RFC 6238) com proteção contra reuso do mesmo código."""

from __future__ import annotations

import hmac
import time

import pyotp

ISSUER = "mapainfra"
STEP_SECONDS = 30


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, username: str) -> str:
    uri: str = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=ISSUER)
    return uri


def verify(secret: str, code: str, last_step: int, now: float | None = None) -> int | None:
    """Valida o código aceitando ±1 janela.

    Devolve o passo de tempo usado (para gravar como último) ou None se inválido.
    Um passo <= last_step é recusado: o mesmo código não serve duas vezes.
    """
    code = code.strip().replace(" ", "")
    if not (len(code) == 6 and code.isdigit()):
        return None
    totp = pyotp.TOTP(secret)
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    for step in (current - 1, current, current + 1):
        if step <= last_step:
            continue
        if hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None
