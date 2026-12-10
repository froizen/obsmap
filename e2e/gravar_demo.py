"""Grava o vídeo de demonstração (~3 min): alerta -> nó vermelho -> runbook -> nó verde.

Roda contra a demo Docker no ar, como os testes e2e, mas em ritmo de gente: o cursor anda
até cada botão, cada passo tem legenda na tela e as pausas dão tempo de ler. Nada é
simulado: a falha é provocada no container, o runbook roda por SSH e a volta ao verde vem
do Prometheus. As esperas reais (o alerta leva ~20 s para disparar) aparecem com legenda.

    OBSMAP_E2E_URL=https://localhost:8443 OBSMAP_E2E_USER=... OBSMAP_E2E_PASSWORD=... \\
        python e2e/gravar_demo.py

Variáveis próprias:
    OBSMAP_DEMO_OUT     pasta do vídeo (padrão: demo-video) -> obsmap-demo.webm
    OBSMAP_DEMO_THEME   dark (padrão) ou light

O login e o cadastro do MFA acontecem num contexto SEM gravação (o segredo TOTP não aparece
no vídeo); a sessão é então reaproveitada no contexto gravado. No CI, o workflow
`demo-video.yml` (manual) roda este script e publica o vídeo como artefato.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pyotp
from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import expect, sync_playwright

from conftest import DEMO_DIR, URL, compose

OUT = Path(os.environ.get("OBSMAP_DEMO_OUT", "demo-video"))
THEME = os.environ.get("OBSMAP_DEMO_THEME", "dark")
SIZE = {"width": 1440, "height": 900}
# segundos do vídeo em que cada momento acontece: o workflow recorta o GIF do README daqui
MARKS: dict[str, float] = {}
_T0 = [0.0]


def mark(name: str) -> None:
    MARKS[name] = round(time.monotonic() - _T0[0], 1)


# Legenda e cursor desenhados na página. Estilo só via CSSOM (el.style), que a CSP do painel
# permite: o vídeo mostra o painel com a CSP de produção, sem bypass.
OVERLAY = """
(() => {
  const install = () => {
    if (window.__demo || !document.body) return;
    const box = document.createElement("div");
    Object.assign(box.style, {
      position: "fixed", left: "50%", bottom: "36px", transform: "translateX(-50%)",
      maxWidth: "980px", padding: "16px 26px", borderRadius: "14px", zIndex: 2147483646,
      background: "rgba(10, 14, 22, 0.88)", color: "#fff", pointerEvents: "none",
      font: "500 24px/1.35 system-ui, -apple-system, 'Segoe UI', sans-serif",
      boxShadow: "0 10px 40px rgba(0,0,0,.45)", border: "1px solid rgba(255,255,255,.12)",
      opacity: "0", transition: "opacity .35s ease", textAlign: "center",
    });
    const title = document.createElement("div");
    const sub = document.createElement("div");
    Object.assign(sub.style, { font: "400 19px/1.4 system-ui, sans-serif", opacity: ".82",
                               marginTop: "4px" });
    box.append(title, sub);
    const cursor = document.createElement("div");
    Object.assign(cursor.style, {
      position: "fixed", left: "0", top: "0", width: "22px", height: "22px",
      margin: "-11px 0 0 -11px", borderRadius: "50%", zIndex: 2147483647,
      background: "rgba(255, 196, 0, .35)", border: "2px solid #ffc400",
      pointerEvents: "none", transition: "transform .12s ease",
    });
    document.body.append(box, cursor);
    document.addEventListener("mousemove", (e) => {
      cursor.style.left = e.clientX + "px";
      cursor.style.top = e.clientY + "px";
    }, true);
    document.addEventListener("mousedown", () => { cursor.style.transform = "scale(.6)"; }, true);
    document.addEventListener("mouseup", () => { cursor.style.transform = ""; }, true);
    window.__demo = {
      caption(t, s) {
        if (!t) { box.style.opacity = "0"; return; }
        title.textContent = t; sub.textContent = s || ""; sub.hidden = !s;
        box.style.opacity = "1";
      },
    };
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", install);
  else install();
})();
"""


def caption(page: Any, title: str, sub: str = "", hold_ms: int = 0) -> None:
    page.evaluate("([t, s]) => window.__demo && window.__demo.caption(t, s)", [title, sub])
    if hold_ms:
        page.wait_for_timeout(hold_ms)


def point(page: Any, target: Any, pause_ms: int = 400) -> None:
    """Leva o cursor até o elemento, devagar (o vídeo não mostra o cursor de verdade).

    Listas que chegam ao vivo (execuções, auditoria) são redesenhadas a cada atualização: se
    o elemento for trocado no meio do caminho, tenta de novo com o novo.
    """
    box = None
    for _ in range(6):
        try:
            target.scroll_into_view_if_needed(timeout=5_000)
            box = target.bounding_box(timeout=5_000)
            break
        except PlaywrightError:
            page.wait_for_timeout(300)
    if box:
        page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] / 2, steps=30)
    page.wait_for_timeout(pause_ms)


def click(page: Any, target: Any) -> None:
    point(page, target)
    target.click()


def node_card(page: Any, name: str) -> Any:
    return page.locator(".node", has=page.locator(".node-name", has_text=re.compile(f"^{name}$")))


def status_class(status: str) -> re.Pattern[str]:
    return re.compile(rf"\bnode-{status}\b")


def login(page: Any, username: str, password: str) -> None:
    """Login com cadastro do MFA no primeiro acesso (fora da gravação)."""
    page.goto(URL + "/")
    form = page.locator("#form-login")
    form.locator("input[name=username]").fill(username)
    form.locator("input[name=password]").fill(password)
    form.locator("button[type=submit]").click()
    expect(page.locator("#view-enroll")).to_be_visible()
    secret = page.locator("#enroll-secret").inner_text().replace(" ", "").strip()
    page.locator("#form-enroll input[name=code]").fill(pyotp.TOTP(secret).now())
    page.locator("#form-enroll button[type=submit]").click()
    expect(page.locator("#view-main")).to_be_visible()


def create_operator(name: str) -> str:
    password = secrets.token_urlsafe(24)
    subprocess.run(  # noqa: S603
        ["docker", "compose", "exec", "-T", "painel", "obsmap", "create-user", name,  # noqa: S607
         "--role", "operator", "--groups", "web", "--actions", "*"],
        cwd=DEMO_DIR, input=f"{password}\n{password}\n", text=True, check=True,
        capture_output=True, timeout=60,
    )  # fmt: skip
    return password


def request_high_risk(page: Any) -> None:
    """O operador pede um runbook de risco alto (pela API, fora da gravação)."""
    me = page.request.get(URL + "/api/auth/me").json()
    r = page.request.post(
        URL + "/api/runs",
        data={"action": "exporter-stop", "targets": ["web-02"]},
        headers={"X-CSRF-Token": me["csrf"]},
    )
    assert r.status == 201, r.text()


def scenes(page: Any, operator_page: Any) -> None:
    page.goto(URL + "/")
    expect(page.locator("#view-main")).to_be_visible()
    page.locator("#btn-mode-cards").click()
    web02 = node_card(page, "web-02")
    expect(web02).to_have_class(status_class("ok"), timeout=90_000)
    page.mouse.move(720, 120)

    # --- abertura
    caption(page, "obsmap", "mapa vivo da infraestrutura, com saúde vinda do Prometheus", 4500)
    caption(page, "Cada cartão é um servidor do inventário", "status, CPU, memória e disco")
    for name in ("web-01", "web-02", "db-01"):
        point(page, node_card(page, name), 1200)
    page.wait_for_timeout(800)
    click(page, page.locator("#btn-mode-hive"))
    caption(page, "A mesma visão em colmeia", "para quando são centenas de nós", 3500)
    click(page, page.locator("#btn-mode-cards"))
    page.wait_for_timeout(800)

    # --- incidente
    caption(page, "1 · Incidente", "o coletor de métricas do web-02 para, fora do painel")
    page.wait_for_timeout(2500)
    compose("exec", "-T", "-u", "obsmap", "web-02", "demo-svc", "stop", "node_exporter")
    point(page, web02, 0)
    mark("incidente")
    expect(web02).to_have_class(status_class("down"), timeout=60_000)
    caption(page, "web-02 ficou vermelho", "o Prometheus não consegue mais coletar (up = 0)", 4000)

    # --- painel do nó
    click(page, web02)
    expect(page.locator("#panel-title")).to_have_text("web-02")
    caption(page, "2 · O operador abre o nó", "status, motivo, métricas e atalhos", 4000)
    ack = page.locator("#panel-marks button", has_text="Estou vendo")
    if ack.count():
        caption(page, "“Estou vendo”", "a equipe inteira sabe quem pegou o caso")
        page.wait_for_timeout(1500)
        click(page, ack)
        page.wait_for_timeout(3000)

    # --- alerta e runbook sugerido
    caption(
        page,
        "3 · Esperando o alerta",
        "InstanceDown dispara depois de 15 s com up = 0 (tempo real, sem corte)",
    )
    page.wait_for_timeout(3000)
    wall_scene(page, "web-02")

    suggestion = page.locator("#panel-suggest .suggest-item", has_text="Reiniciar node_exporter")
    expect(suggestion).to_be_visible(timeout=120_000)
    caption(page, "O alerta disparou", "e o catálogo sugere o runbook aprovado para ele")
    point(page, suggestion, 3500)
    click(page, suggestion.get_by_role("button", name="Executar"))

    dialog = page.locator("#dlg-confirm")
    expect(dialog).to_be_visible()
    caption(
        page,
        "4 · Confirmação",
        "o servidor valida alvo, permissão e risco; nenhuma senha passa pelo navegador",
    )
    page.wait_for_timeout(4000)
    command = dialog.locator(".cmd pre")
    expect(command).not_to_have_text(re.compile("montando"), timeout=10_000)
    caption(page, "O comando exato aparece antes de rodar", "montado no servidor pelo runbook")
    point(page, command, 4000)
    confirm_ack = page.locator("#confirm-ack")
    if confirm_ack.is_visible():
        click(page, confirm_ack)
        confirm_ack.check()
    click(page, dialog.locator("button[type=submit]"))
    expect(dialog).to_be_hidden()

    # --- execução e verificação
    caption(
        page,
        "5 · Executando por SSH",
        "chave de host conferida; depois o painel reconsulta o Prometheus",
    )
    run = page.locator("#panel-runs .node-run", has_text="Reiniciar node_exporter").first
    expect(run).to_be_visible(timeout=30_000)
    live = page.locator("#panel-runs .live-out")
    expect(live).to_contain_text("node_exporter", timeout=60_000)
    caption(page, "A saída chega ao vivo", "só para quem pode executar este runbook neste nó")
    point(page, live, 3500)
    point(page, run, 0)
    expect(run.locator(".verif-ok")).to_be_visible(timeout=150_000)
    expect(web02).to_have_class(status_class("ok"), timeout=30_000)
    caption(page, "Voltou a verde", "verificado no Prometheus, não só “o comando terminou”")
    mark("verde")
    point(page, run.locator(".verif-ok"), 3500)
    point(page, web02, 3000)

    # --- segunda pessoa
    caption(page, "6 · Risco alto exige outra pessoa", "o operador bruno pede para parar o coletor")
    request_high_risk(operator_page)
    page.wait_for_timeout(2500)
    click(page, page.locator('[data-tab="runs"]'))
    row = page.locator("#runs-body tr", has_text="exporter-stop").first
    expect(row).to_contain_text("aguardando aprovação", timeout=15_000)
    point(page, row, 0)
    caption(page, "Aguardando aprovação", "quem pediu não aprova; o servidor recusa até pela API")
    page.wait_for_timeout(4500)
    caption(page, "Outra pessoa decide", "aqui o admin rejeita: o web-02 continua no ar")
    point(page, row.get_by_role("button", name="Aprovar"), 1500)
    click(page, row.get_by_role("button", name="Rejeitar"))
    expect(row).to_contain_text("rejeitada", timeout=15_000)
    page.wait_for_timeout(2500)

    # --- auditoria
    click(page, page.locator('[data-tab="audit"]'))
    audit = page.locator("#audit-body")
    expect(audit).to_contain_text("run.verified", timeout=15_000)
    caption(
        page,
        "7 · Tudo auditado",
        "append-only, com hash encadeado: editar uma linha quebra a cadeia",
    )
    point(page, audit.locator("tr").first, 6000)

    click(page, page.locator('[data-tab="map"]'))
    discovered_scene(page)
    page.mouse.move(720, 120, steps=20)
    caption(
        page,
        "obsmap",
        "self-hosted · Prometheus, Zabbix e Kubernetes · RBAC, MFA, duas pessoas, auditoria",
        6000,
    )


def wall_scene(page: Any, problem: str) -> None:
    """A parede da TV com o problema em destaque; volta ao mapa com o painel como estava."""
    click(page, page.locator("#btn-wall"))
    expect(page.locator("#view-wall")).to_be_visible()
    tile = page.locator(".wtile", has_text=problem)
    expect(tile).to_have_class(re.compile(r"\bbig\b"), timeout=15_000)
    caption(
        page, "Enquanto isso, na TV do NOC", "o problema vai para o começo, com há quanto tempo"
    )
    point(page, tile, 5000)
    caption(page, "")  # a legenda cobriria a linha do tempo, no rodapé
    point(page, page.locator("#wall-ticker li").first, 2500)
    caption(
        page,
        "A linha do tempo registra cada mudança",
        "e a TV avisa em letras grandes se perder a conexão",
    )
    page.wait_for_timeout(3500)
    click(page, page.locator("#wall-exit"))
    expect(page.locator("#view-main")).to_be_visible()
    caption(page, "")


def discovered_scene(page: Any) -> None:
    """Alvos que o Prometheus coleta e o inventário não lista; o YAML para promover."""
    zone = page.locator(".zone-disc")
    expect(zone).to_have_count(1, timeout=70_000)  # a lista é lida no máximo por minuto
    point(page, zone, 0)
    caption(
        page,
        "8 · Descobertos, não gerenciados",
        "o que o Prometheus coleta e o inventário não lista (só admin vê)",
    )
    page.wait_for_timeout(3500)
    toggle = zone.locator(".zone-toggle")
    if toggle.get_attribute("aria-expanded") != "true":
        click(page, toggle)
    card = zone.locator(".disc-card").first
    expect(card).to_be_visible()
    click(page, card.locator("input"))
    click(page, zone.locator(".disc-tools .btn-primary"))
    dialog = page.locator("#dlg-yaml")
    expect(dialog).to_be_visible()
    caption(
        page,
        "O trecho para promover ao inventário",
        "uma pessoa revisa e cola: o painel nunca escreve o inventory.yaml",
    )
    point(page, page.locator("#yaml-text"), 5500)
    click(page, page.locator("#yaml-close"))
    expect(dialog).to_be_hidden()
    caption(page, "")


def main() -> int:
    if not URL:
        print("defina OBSMAP_E2E_URL (demo Docker no ar)", file=sys.stderr)
        return 2
    OUT.mkdir(parents=True, exist_ok=True)
    operator = f"bruno-{secrets.token_hex(2)}"
    operator_pw = create_operator(operator)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=os.environ.get("OBSMAP_E2E_CHANNEL") or None)
        common: dict[str, Any] = {
            "ignore_https_errors": True,  # CA interna do Caddy na demo
            "viewport": SIZE,
            "locale": "pt-BR",
            "color_scheme": THEME,
        }
        # sessões sem gravação: login + MFA do admin e do operador
        setup = browser.new_context(**common)
        login(setup.new_page(), os.environ["OBSMAP_E2E_USER"], os.environ["OBSMAP_E2E_PASSWORD"])
        state = setup.storage_state()
        setup.close()
        op_ctx = browser.new_context(**common)
        op_page = op_ctx.new_page()
        login(op_page, operator, operator_pw)

        rec = browser.new_context(
            **common,
            storage_state=state,
            record_video_dir=str(OUT / "raw"),
            record_video_size=SIZE,
        )
        rec.add_init_script(OVERLAY)
        page = rec.new_page()
        _T0[0] = time.monotonic()  # o vídeo começa com a página
        ok = False
        try:
            scenes(page, op_page)
            ok = True
        finally:
            video = page.video
            rec.close()  # finaliza o arquivo
            op_ctx.close()
            browser.close()
            if video is not None:
                final = OUT / ("obsmap-demo.webm" if ok else "obsmap-demo-falhou.webm")
                Path(video.path()).replace(final)
                print(f"vídeo: {final}")
                (OUT / "marcas.json").write_text(json.dumps(MARKS), encoding="utf-8")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
