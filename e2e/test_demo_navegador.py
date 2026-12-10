"""O fluxo do produto, clicando na interface: alerta -> nó vermelho -> runbook -> nó verde.

Roda contra a demo Docker (nós com SSH e node_exporter reais). Os testes rodam em ordem e
compartilham a mesma sessão do navegador (ver conftest.py).
"""

from __future__ import annotations

import re
from typing import Any

from playwright.sync_api import expect

from conftest import URL, compose


def node_card(page: Any, name: str) -> Any:
    return page.locator(".node", has=page.locator(".node-name", has_text=re.compile(f"^{name}$")))


def status_class(status: str) -> re.Pattern[str]:
    return re.compile(rf"\bnode-{status}\b")


def test_alerta_runbook_e_volta_a_verde(page: Any) -> None:
    card = node_card(page, "web-02")
    expect(card).to_have_class(status_class("ok"), timeout=60_000)

    # incidente: o coletor de métricas de web-02 cai (fora do painel, como na vida real)
    compose("exec", "-T", "-u", "obsmap", "web-02", "demo-svc", "stop", "node_exporter")
    expect(card).to_have_class(status_class("down"), timeout=60_000)

    # o alerta InstanceDown dispara (~15 s com up=0) e o painel sugere o runbook certo
    card.click()
    suggestion = page.locator("#panel-suggest .suggest-item", has_text="Reiniciar node_exporter")
    expect(suggestion).to_be_visible(timeout=90_000)
    suggestion.get_by_role("button", name="Executar").click()

    dialog = page.locator("#dlg-confirm")
    expect(dialog).to_be_visible()
    expect(dialog).to_contain_text("web-02")
    # o comando exato, montado no servidor, aparece antes de confirmar
    expect(dialog.locator(".cmd pre")).to_have_text(
        "demo-svc restart node_exporter && demo-svc status node_exporter", timeout=10_000
    )
    ack = page.locator("#confirm-ack")
    if ack.is_visible():
        ack.check()
    dialog.locator("button[type=submit]").click()
    expect(dialog).to_be_hidden()
    # enquanto roda/verifica, o cartão ganha o anel (chega pelo stream, sem recarregar)
    expect(card).to_have_class(re.compile(r"\brun-(running|verifying)\b"), timeout=30_000)
    # a saída chega no painel do nó enquanto roda (e fica lá, marcada, quando termina)
    live = page.locator("#panel-runs .live-out")
    expect(live).to_contain_text("node_exporter: rodando", timeout=60_000)

    # roda por SSH e o painel reconsulta o Prometheus até o nó normalizar
    run = page.locator("#panel-runs .node-run", has_text="Reiniciar node_exporter").first
    expect(run).to_be_visible(timeout=30_000)
    expect(run.locator(".verif-ok")).to_be_visible(timeout=150_000)
    expect(run).to_contain_text("voltou a verde")
    expect(card).to_have_class(status_class("ok"), timeout=30_000)

    # e fica na auditoria, com o resultado da verificação
    page.locator('[data-tab="audit"]').click()
    audit = page.locator("#audit-body")
    for event in ("run.requested", "run.finished", "run.verified"):
        expect(audit).to_contain_text(event, timeout=15_000)


def test_admin_nao_aprova_o_proprio_pedido(page: Any) -> None:
    """Risco alto exige outra pessoa, inclusive para o admin: na tela e no servidor."""
    page.locator('[data-tab="map"]').click()
    node_card(page, "web-01").click()
    page.locator("#run-action").select_option("exporter-stop")
    confirm = page.locator("#run-confirm")
    if confirm.is_visible():
        confirm.check()
    page.locator("#form-run button[type=submit]").click()

    page.locator('[data-tab="runs"]').click()
    row = page.locator("#runs-body tr", has_text="exporter-stop").first
    expect(row).to_contain_text("aguardando aprovação", timeout=15_000)
    expect(row).to_contain_text("aguardando outra pessoa aprovar")
    expect(row.get_by_role("button", name="Aprovar")).to_have_count(0)

    # a tela esconde o botão, mas quem garante é o servidor: aprovar pela API dá 403
    me = page.request.get(URL + "/api/auth/me").json()
    runs = page.request.get(URL + "/api/runs?limit=30").json()
    pending = next(
        r for r in runs if r["action"] == "exporter-stop" and r["status"] == "pending_approval"
    )
    r = page.request.post(
        f"{URL}/api/runs/{pending['id']}/approve", headers={"X-CSRF-Token": me["csrf"]}
    )
    assert r.status == 403, r.text()

    # limpa: cancela o pedido (o nó continua no ar)
    row.get_by_role("button", name="Cancelar").click()
    expect(row).to_contain_text("cancelada", timeout=15_000)


def test_sem_violacao_de_csp_e_com_cabecalhos(page: Any) -> None:
    """A interface inteira funciona com CSP estrita: nenhum erro no console ao navegar."""
    errors: list[str] = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(str(e)))
    response = page.reload()
    assert response is not None
    csp = response.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp and "unsafe-inline" not in csp, csp
    if URL.startswith("https://"):  # HSTS só faz sentido (e só é enviado) em HTTPS
        assert "max-age" in response.headers.get("strict-transport-security", "")
    expect(page.locator("#view-main")).to_be_visible()
    for tab in ("map", "runs", "users", "audit"):
        page.locator(f'[data-tab="{tab}"]').click()
        page.wait_for_timeout(500)
    assert not errors, errors


def test_saude_chega_pelo_stream(page: Any) -> None:
    """/api/stream entrega a saúde como SSE, inclusive atrás do Caddy (sem acumular)."""
    got = page.evaluate(
        """async () => {
          const ctl = new AbortController();
          setTimeout(() => ctl.abort(), 15000); // preso num buffer: falha em vez de travar
          const r = await fetch('/api/stream', { signal: ctl.signal });
          const reader = r.body.getReader();
          const dec = new TextDecoder();
          let text = '';
          while (!text.includes('event: health')) {
            const { value, done } = await reader.read();
            if (done) break;
            text += dec.decode(value);
          }
          ctl.abort();
          return { type: r.headers.get('content-type'), text };
        }"""
    )
    assert got["type"].startswith("text/event-stream"), got["type"]
    assert "event: health" in got["text"] and '"nodes"' in got["text"]


def test_grafico_de_cpu_e_so_problemas(page: Any) -> None:
    """Cartão com o gráfico de CPU (query_range no Prometheus real); filtro "Só problemas"."""
    page.locator('[data-tab="map"]').click()
    expect(node_card(page, "web-01").locator(".spark-svg")).to_be_visible(timeout=90_000)
    page.locator("#btn-problems").click()
    expect(page.locator("#map")).to_contain_text("nenhum nó com problema")
    page.locator("#btn-problems").click()
    expect(node_card(page, "web-01")).to_be_visible()


def test_colmeia(page: Any) -> None:
    """Visão em colmeia: um hexágono por nó, clique abre o painel, escolha sobrevive ao F5."""
    page.locator('[data-tab="map"]').click()
    page.locator("#btn-mode-hive").click()
    hexes = page.locator("#map .hex")
    total = int(page.locator(".stat-total .stat-value").inner_text())
    expect(hexes).to_have_count(total)
    name = page.locator(".hex-name", has_text=re.compile("^web-02$"))
    web02 = page.locator("#map .hex", has=name)
    expect(web02).to_have_class(re.compile(r"\bst-ok\b"), timeout=30_000)
    web02.click()
    expect(page.locator("#panel-title")).to_have_text("web-02")
    page.reload()
    expect(page.locator("#map .hex").first).to_be_visible(timeout=15_000)
    page.locator("#btn-mode-cards").click()  # os outros testes usam os cartões
    expect(node_card(page, "web-01")).to_be_visible()


def test_parede_pelo_admin(page: Any) -> None:
    """Botão Parede: tela cheia da TV, um cartão por nó, e volta ao mapa."""
    page.locator('[data-tab="map"]').click()
    page.locator("#btn-wall").click()
    expect(page.locator("#view-wall")).to_be_visible()
    expect(page.locator("#wall-counts b").first).to_be_visible()
    expect(page.locator("#wall-tiles .wtile")).to_have_count(3)  # os 3 nós da demo
    expect(page.locator("#wall-live-text")).to_contain_text("ao vivo", timeout=30_000)
    page.mouse.move(5, 5)  # os botões somem sem movimento do mouse
    page.mouse.move(60, 40)
    page.locator("#wall-exit").click()
    expect(page.locator("#view-main")).to_be_visible()


def test_conta_tela_so_ve_a_parede(page: Any) -> None:
    """Papel tela: entra sem MFA direto na parede; o servidor recusa o resto."""
    import secrets
    import subprocess

    from conftest import DEMO_DIR

    name = f"tv-{secrets.token_hex(3)}"
    password = secrets.token_urlsafe(24)
    subprocess.run(  # noqa: S603
        ["docker", "compose", "exec", "-T", "painel", "obsmap", "create-user", name,  # noqa: S607
         "--role", "display", "--groups", "*"],
        cwd=DEMO_DIR, input=f"{password}\n{password}\n", text=True, check=True,
        capture_output=True, timeout=60,
    )  # fmt: skip
    ctx = page.context.browser.new_context(ignore_https_errors=True, locale="pt-BR")
    try:
        tv = ctx.new_page()
        tv.goto(URL + "/")
        tv.locator("#form-login input[name=username]").fill(name)
        tv.locator("#form-login input[name=password]").fill(password)
        tv.locator("#form-login button[type=submit]").click()
        expect(tv.locator("#view-wall")).to_be_visible(timeout=15_000)
        expect(tv.locator("#wall-tiles .wtile")).to_have_count(3)
        status = tv.evaluate(
            "Promise.all(['/api/runs', '/api/actions', '/api/audit', '/api/admin/users']"
            ".map((p) => fetch(p).then((r) => r.status)))"
        )
        assert status == [403, 403, 403, 403], status
        cookie = next(c for c in ctx.cookies() if c["name"] == "__Host-obsmap_session")
        assert cookie["expires"] > 0  # persistente: a TV sobrevive a reinício do navegador
    finally:
        ctx.close()


def test_link_direto_abre_o_no(page: Any) -> None:
    """Link das notificações e do Alertmanager: #no= aceita o nome ou o valor de um label."""
    page.goto(URL + "/#no=web-02:9100")  # como viria de {{ .Labels.instance }}
    expect(page.locator("#panel-title")).to_have_text("web-02", timeout=10_000)
    expect(page).not_to_have_url(re.compile("#no="))  # o fragmento é consumido
    page.goto(URL + "/#no=nao-existe")
    expect(page.locator("#toasts")).to_contain_text("não está no inventário")
