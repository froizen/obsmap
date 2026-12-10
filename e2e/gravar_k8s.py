"""Grava o vídeo do Kubernetes (~1,5 min): workload amarelo -> rollout restart -> verde.

Roda contra o modo local do tutorial: fontes falsas (`tools/fake_sources.py`: Prometheus com
kube-state-metrics na 9099 e API Kubernetes em HTTPS na 9097) e `obsmap serve` com o
`examples/obsmap.env.local`. A falha é provocada no Prometheus falso; o rollout restart vai
de verdade, por HTTPS e com token, à API falsa, e a volta ao verde vem da saúde lida de novo.

    OBSMAP_E2E_URL=http://127.0.0.1:8000 OBSMAP_E2E_USER=... OBSMAP_E2E_PASSWORD=... \\
        python e2e/gravar_k8s.py

Variáveis próprias:
    OBSMAP_DEMO_OUT     pasta do vídeo (padrão: demo-video) -> obsmap-k8s.webm e marcas-k8s.json
    OBSMAP_DEMO_THEME   dark (padrão) ou light
    OBSMAP_FAKE_URL     Prometheus falso (padrão: http://127.0.0.1:9099)

Mesmas regras do `gravar_demo.py`: login e MFA fora da gravação, legenda e cursor desenhados
na página com a CSP de produção.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

from gravar_demo import (
    _T0,
    MARKS,
    OUT,
    OVERLAY,
    SIZE,
    THEME,
    caption,
    click,
    login,
    mark,
    point,
    wall_scene,
)
from playwright.sync_api import expect, sync_playwright

from conftest import URL

FAKE = os.environ.get("OBSMAP_FAKE_URL", "http://127.0.0.1:9099").rstrip("/")


def fake(path: str) -> None:
    """Controle do Prometheus falso (provoca a falha no workload)."""
    if not FAKE.startswith(("http://127.0.0.1", "http://localhost")):
        raise SystemExit("OBSMAP_FAKE_URL precisa ser local")
    # URL local, conferida acima
    urllib.request.urlopen(f"{FAKE}/control/{path}", timeout=10).read()  # noqa: S310


def workload(page: Any, name: str) -> Any:
    return page.locator(
        ".zone-k8s .node.wl", has=page.locator(".node-name", has_text=re.compile(f"^{name}$"))
    )


def scenes(page: Any) -> None:
    page.goto(URL + "/")
    expect(page.locator("#view-main")).to_be_visible()
    page.locator("#btn-mode-cards").click()
    zone = page.locator(".zone-k8s")
    checkout = workload(page, "checkout")
    expect(checkout).to_have_class(re.compile(r"\bnode-ok\b"), timeout=60_000)
    page.mouse.move(720, 120)

    # --- abertura
    caption(
        page,
        "obsmap · Kubernetes",
        "o cluster entra no mapa pelo kube-state-metrics que o Prometheus já coleta",
        4500,
    )
    point(page, zone.locator(".zone-head"), 0)
    caption(
        page,
        "Cada cartão é um workload",
        "Deployment, StatefulSet ou DaemonSet, só nos namespaces liberados",
    )
    for name in ("vitrine", "checkout"):
        point(page, workload(page, name), 1500)
    page.wait_for_timeout(800)

    # --- incidente
    caption(page, "1 · Incidente", "um container do checkout entra em CrashLoopBackOff")
    page.wait_for_timeout(2500)
    fake("k8s/crash/loja/checkout")
    mark("incidente")
    point(page, checkout, 0)
    expect(checkout).to_have_class(re.compile(r"\bnode-(warning|critical|down)\b"), timeout=30_000)
    caption(page, "checkout pede atenção", "reinícios do container e réplica fora do ar", 4000)
    wall_scene(page, "loja/checkout")

    # --- painel do workload
    point(page, checkout, 0)
    click(page, checkout)
    panel = page.locator("#panel")
    expect(panel.locator("#panel-title")).to_have_text("checkout")
    pod = panel.locator(".pod.pod-bad").first
    expect(pod).to_be_visible(timeout=15_000)
    caption(page, "2 · Pods e containers", "o detalhe vem da API do cluster, só quando alguém abre")
    point(page, pod, 4500)

    suggestion = panel.locator(".suggest")
    expect(suggestion).to_contain_text("Reiniciar workload", timeout=30_000)
    caption(
        page,
        "O alerta sugere o runbook",
        "KubePodCrashLooping -> rollout restart, aprovado no catálogo",
    )
    point(page, suggestion, 3500)
    click(page, suggestion.locator(".btn-primary").first)

    dialog = page.locator("#dlg-confirm")
    expect(dialog).to_be_visible()
    command = dialog.locator(".cmd pre")
    expect(command).to_contain_text("rollout restart", timeout=10_000)
    caption(
        page,
        "3 · O equivalente em kubectl",
        "o servidor confere cluster, namespace liberado e permissão",
    )
    point(page, command, 4500)
    caption(
        page,
        "Nenhum token passa pelo navegador",
        "a credencial do cluster fica no servidor; TLS sempre verificado",
    )
    page.wait_for_timeout(3000)
    confirm_ack = page.locator("#confirm-ack")
    if confirm_ack.is_visible():
        click(page, confirm_ack)
        confirm_ack.check()
    click(page, dialog.locator("button[type=submit]"))
    expect(dialog).to_be_hidden()

    # --- execução e verificação
    caption(
        page,
        "4 · Rollout restart pela API do cluster",
        "pods novos sobem; depois o painel confere a saúde",
    )
    run = panel.locator(".node-run", has_text="Reiniciar workload").first
    expect(run).to_be_visible(timeout=30_000)
    point(page, run, 0)
    expect(checkout).to_have_class(re.compile(r"\bnode-ok\b"), timeout=90_000)
    expect(run.locator(".verif-ok")).to_be_visible(timeout=90_000)
    caption(page, "Voltou a verde", "verificado de novo na fonte, não só “o comando terminou”")
    mark("verde")
    point(page, run.locator(".verif-ok"), 3500)
    point(page, checkout, 3000)

    # --- auditoria
    click(page, page.locator('[data-tab="audit"]'))
    audit = page.locator("#audit-body")
    expect(audit).to_contain_text("k8s-rollout-restart", timeout=15_000)
    caption(
        page,
        "5 · Tudo auditado",
        "alvo cluster/namespace/workload e o comando equivalente, com hash encadeado",
    )
    point(page, audit.locator("tr", has_text="k8s-rollout-restart").first, 6000)

    click(page, page.locator('[data-tab="map"]'))
    page.mouse.move(720, 120, steps=20)
    caption(
        page,
        "obsmap",
        "só três ações fixas no cluster: rollout restart, escalar e recriar pod",
        6000,
    )


def main() -> int:
    if not URL:
        print("defina OBSMAP_E2E_URL (modo local no ar, com as fontes falsas)", file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    fake("reset")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=os.environ.get("OBSMAP_E2E_CHANNEL") or None)
        common: dict[str, Any] = {"viewport": SIZE, "locale": "pt-BR", "color_scheme": THEME}
        setup = browser.new_context(**common)
        login(setup.new_page(), os.environ["OBSMAP_E2E_USER"], os.environ["OBSMAP_E2E_PASSWORD"])
        state = setup.storage_state()
        setup.close()

        rec = browser.new_context(
            **common,
            storage_state=state,
            record_video_dir=str(OUT / "raw-k8s"),
            record_video_size=SIZE,
        )
        rec.add_init_script(OVERLAY)
        page = rec.new_page()
        _T0[0] = time.monotonic()
        ok = False
        try:
            scenes(page)
            ok = True
        finally:
            video = page.video
            rec.close()
            browser.close()
            fake("reset")
            if video is not None:
                final = OUT / ("obsmap-k8s.webm" if ok else "obsmap-k8s-falhou.webm")
                Path(video.path()).replace(final)
                print(f"vídeo: {final}")
                # o workflow recorta o GIF do README entre as marcas
                (OUT / "marcas-k8s.json").write_text(json.dumps(MARKS), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
