"""Fixtures dos testes no navegador (Playwright) contra a demo Docker já no ar.

Variáveis:
    OBSMAP_E2E_URL        ex.: https://localhost:8443 (sem ela, os testes são pulados)
    OBSMAP_E2E_USER       admin criado pelo CLI, ainda sem MFA (o teste cadastra o TOTP)
    OBSMAP_E2E_PASSWORD
    OBSMAP_E2E_ARTIFACTS  pasta do vídeo e do trace (padrão: e2e-artifacts)
    OBSMAP_E2E_CHANNEL    opcional: navegador já instalado (ex.: msedge, chrome) em vez do
                          Chromium baixado pelo `playwright install`
    OBSMAP_E2E_VIDEO      0 desliga a gravação (o vídeo precisa do ffmpeg do Playwright)

O vídeo da sessão fica salvo como artefato do CI: é a própria demo gravada.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pyotp
import pytest

URL = os.environ.get("OBSMAP_E2E_URL", "").rstrip("/")
DEMO_DIR = Path(__file__).resolve().parent.parent / "deploy" / "demo"
ARTIFACTS = Path(os.environ.get("OBSMAP_E2E_ARTIFACTS", "e2e-artifacts"))


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if not URL:
        skip = pytest.mark.skip(reason="defina OBSMAP_E2E_URL (demo Docker no ar)")
        for item in items:
            item.add_marker(skip)


def compose(*args: str) -> str:
    """`docker compose ...` na pasta da demo (para provocar o incidente)."""
    # comando fixo do teste (args vêm do próprio código, não de entrada externa)
    out = subprocess.run(  # noqa: S603
        ["docker", "compose", *args],  # noqa: S607
        cwd=DEMO_DIR,
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    return out.stdout


@pytest.fixture(scope="session")
def page() -> Iterator[Any]:
    """Uma sessão de navegador para todos os testes: login + cadastro do MFA uma vez só."""
    from playwright.sync_api import expect, sync_playwright

    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        video: dict[str, Any] = {}
        if os.environ.get("OBSMAP_E2E_VIDEO", "1") != "0":
            video = {
                "record_video_dir": str(ARTIFACTS / "video"),
                "record_video_size": {"width": 1440, "height": 900},
            }
        browser = pw.chromium.launch(channel=os.environ.get("OBSMAP_E2E_CHANNEL") or None)
        context = browser.new_context(
            # a demo usa a CA interna do Caddy; o navegador de teste não a conhece
            ignore_https_errors=True,
            viewport={"width": 1440, "height": 900},
            locale="pt-BR",
            **video,
        )
        context.tracing.start(screenshots=True, snapshots=True)
        pg = context.new_page()
        try:
            _login(pg, expect)
            yield pg
        finally:
            context.tracing.stop(path=str(ARTIFACTS / "trace.zip"))
            context.close()  # grava o vídeo
            browser.close()


def _login(pg: Any, expect: Any) -> None:
    pg.goto(URL + "/")
    login = pg.locator("#form-login")
    expect(login).to_be_visible()
    login.locator("input[name=username]").fill(os.environ["OBSMAP_E2E_USER"])
    login.locator("input[name=password]").fill(os.environ["OBSMAP_E2E_PASSWORD"])
    login.locator("button[type=submit]").click()

    # primeiro login de um admin criado no terminal: cadastra o MFA
    expect(pg.locator("#view-enroll")).to_be_visible()
    secret = pg.locator("#enroll-secret").inner_text().replace(" ", "").strip()
    assert secret, "segredo TOTP não apareceu na tela de cadastro"
    enroll = pg.locator("#form-enroll")
    enroll.locator("input[name=code]").fill(pyotp.TOTP(secret).now())
    enroll.locator("button[type=submit]").click()
    expect(pg.locator("#view-main")).to_be_visible()
