"""Notificações: o que só o obsmap sabe, sem vazar segredo e sem travar ninguém."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from obsmap import cli, notify
from obsmap.actions import load_catalog
from obsmap.config import ConfigError, NotifySettings, Settings
from obsmap.notify import (
    AuditTranslator,
    Notification,
    Notifier,
    TelegramChannel,
    WebhookChannel,
    build_channels,
)
from obsmap.web.app import build_state, create_app

EXAMPLES = Path(__file__).parent.parent / "examples"
TOKEN = "123456:SEGREDO-DO-BOT-nao-pode-vazar"
BASE = "https://obsmap.exemplo"


@pytest.fixture(autouse=True)
def _sem_espera(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(notify, "BACKOFF_S", (0.0, 0.0))


def translator(runs: dict[str, dict[str, Any]] | None = None) -> AuditTranslator:
    catalog = load_catalog(EXAMPLES / "actions.yaml")
    return AuditTranslator(BASE, catalog, lambda rid: (runs or {}).get(rid))


def rec(event: str, actor: str | None, data: dict[str, Any]) -> dict[str, Any]:
    return {"seq": 1, "ts": "x", "event": event, "actor": actor, "data": data}


def a_note(**kw: Any) -> Notification:
    base: dict[str, Any] = dict(
        kind="security", event="x", severity="info", title="T", lines=["l"], url=BASE + "/"
    )
    return Notification(**{**base, **kw})


class Recorder:
    """Transporte falso: guarda as requisições e responde com a função dada."""

    def __init__(self, reply: Callable[[httpx.Request], httpx.Response] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.reply = reply or (lambda _r: httpx.Response(200, json={"ok": True}))

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            self.requests.append(request)
            return self.reply(request)

        return httpx.MockTransport(handler)


# --- tradução da auditoria --------------------------------------------------------------


def test_aprovacao_pendente_sem_comando_nem_parametros() -> None:
    notes = translator().translate(
        rec(
            "run.requested",
            "ana",
            {
                "run": "r1",
                "action": "service-restart",
                "risk": "high",
                "targets": ["web-02"],
                "params": {"service": "nginx"},
                "command": "sudo systemctl restart nginx",
                "needs_approval": True,
            },
        )
    )
    assert [n.event for n in notes] == ["approval_pending"]
    n = notes[0]
    assert n.kind == "approval" and n.url == f"{BASE}/#execucao=r1"
    text = n.text()
    assert "ana" in text and "web-02" in text and "alto" in text
    assert "systemctl" not in text and "nginx" not in json.dumps(n.data)


def test_pedido_sem_aprovacao_nao_notifica() -> None:
    notes = translator().translate(
        rec("run.requested", "ana", {"run": "r1", "action": "uptime", "needs_approval": False})
    )
    assert notes == []


def test_chave_de_host_recusada_vira_alerta_de_seguranca_e_falha() -> None:
    t = translator({"r2": {"action": "uptime", "targets": ["web-01"]}})
    notes = t.translate(
        rec(
            "run.finished",
            "ana",
            {"run": "r2", "status": "failed", "targets": [{"node": "web-01", "status": "refused"}]},
        )
    )
    assert [(n.kind, n.event) for n in notes] == [
        ("security", "host_key_mismatch"),
        ("run_failed", "run_failed"),
    ]
    assert notes[0].severity == "critical" and notes[0].url == f"{BASE}/#no=web-01"


def test_verificacao_falhou_e_passou() -> None:
    t = translator({"r3": {"action": "service-restart", "targets": ["web-02"]}})
    bad = t.translate(
        rec(
            "run.verified",
            "ana",
            {"run": "r3", "result": "failed", "nodes": {"web-02": "down"}, "timeout_s": 120},
        )
    )
    assert bad[0].kind == "run_failed" and "não normalizou" in bad[0].text()
    assert bad[0].url == f"{BASE}/#no=web-02"
    ok = t.translate(rec("run.verified", "ana", {"run": "r3", "result": "passed", "elapsed_s": 9}))
    assert ok[0].kind == "run" and ok[0].event == "run_verified"
    assert t.translate(rec("run.verified", None, {"run": "r3", "result": "interrupted"})) == []


def test_sucesso_com_verify_espera_a_verificacao() -> None:
    t = translator({"r4": {"action": "service-restart", "targets": ["web-02"]}})
    done = rec("run.finished", "ana", {"run": "r4", "status": "succeeded", "targets": []})
    assert t.translate(done) == []  # service-restart tem verify: o aviso vem no run.verified


def test_eventos_de_seguranca_de_admin() -> None:
    t = translator()
    created = t.translate(
        rec("admin.user_created", "adm", {"user": {"username": "bia", "role": "admin"}})
    )
    assert created[0].event == "admin_granted" and "bia" in created[0].text()
    assert (
        t.translate(
            rec("admin.user_created", "adm", {"user": {"username": "leo", "role": "reader"}})
        )
        == []
    )
    promoted = t.translate(
        rec("admin.user_updated", "adm", {"user": "leo", "changes": {"role": "admin"}})
    )
    assert promoted[0].event == "admin_granted"
    forgot = t.translate(rec("admin.host_key_forgotten", "adm", {"node": "db-01"}))
    assert forgot[0].event == "host_key_forgotten"
    assert t.translate(rec("auth.login", "ana", {})) == []


# --- canais ------------------------------------------------------------------------------


async def test_telegram_formata_escapa_e_nao_vaza_token(caplog: pytest.LogCaptureFixture) -> None:
    r = Recorder()
    ch = TelegramChannel(TOKEN, "-100123", "https://api.telegram.org", 5, r.transport())
    await ch.send(a_note(title="<script>x</script>", lines=["a & b"]))
    req = r.requests[0]
    assert req.url.path == f"/bot{TOKEN}/sendMessage"
    body = json.loads(req.content)
    assert body["chat_id"] == "-100123" and body["parse_mode"] == "HTML"
    assert "&lt;script&gt;" in body["text"] and "a &amp; b" in body["text"]
    assert f'<a href="{BASE}/">Abrir no obsmap</a>' in body["text"]

    # erro de rede: a mensagem do httpx traz a URL com o token; o log não pode trazer
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"falhou {request.url}")

    bad = TelegramChannel(
        TOKEN, "-100123", "https://api.telegram.org", 5, httpx.MockTransport(boom)
    )
    notifier = Notifier([bad], frozenset({"security"}), translator())
    with caplog.at_level(logging.DEBUG):
        reason = await notifier.deliver(bad, a_note())
    assert reason == "ConnectError"
    assert TOKEN not in caplog.text and "SEGREDO" not in caplog.text


async def test_telegram_429_respeita_retry_after_e_entrega() -> None:
    replies = [
        httpx.Response(429, json={"ok": False, "parameters": {"retry_after": 0}}),
        httpx.Response(200, json={"ok": True}),
    ]
    r = Recorder(lambda _req: replies.pop(0))
    ch = TelegramChannel(TOKEN, "1", "https://api.telegram.org", 5, r.transport())
    assert await Notifier([ch], frozenset(), translator()).deliver(ch, a_note()) == "ok"
    assert len(r.requests) == 2


async def test_telegram_erro_do_cliente_nao_repete() -> None:
    r = Recorder(lambda _req: httpx.Response(400, json={"description": "chat not found"}))
    ch = TelegramChannel(TOKEN, "1", "https://api.telegram.org", 5, r.transport())
    reason = await Notifier([ch], frozenset(), translator()).deliver(ch, a_note())
    assert reason == "HTTP 400: chat not found" and len(r.requests) == 1


async def test_webhook_assina_com_hmac_e_repete_em_5xx() -> None:
    replies = [httpx.Response(503), httpx.Response(204)]
    r = Recorder(lambda _req: replies.pop(0))
    ch = WebhookChannel("https://hooks.exemplo/abc", b"segredo-compartilhado", 5, r.transport())
    n = a_note(event="approval_pending", kind="approval", data={"run": "r1"})
    assert await Notifier([ch], frozenset(), translator()).deliver(ch, n) == "ok"
    req = r.requests[-1]
    body = req.content
    ts = req.headers["X-Obsmap-Timestamp"]
    expected = hmac.new(b"segredo-compartilhado", ts.encode() + b"." + body, hashlib.sha256)
    assert req.headers["X-Obsmap-Signature"] == "sha256=" + expected.hexdigest()
    payload = json.loads(body)
    assert payload["event"] == "approval_pending" and payload["text"].startswith("T\n")
    assert payload["data"] == {"run": "r1"} and len(r.requests) == 2


# --- fila, filtro e deduplicação ------------------------------------------------------------


async def test_filtro_de_eventos_e_dedupe_de_login_bloqueado() -> None:
    r = Recorder()
    ch = WebhookChannel("https://hooks.exemplo/x", None, 5, r.transport())
    n = Notifier([ch], frozenset({"security"}), translator())
    n.start()
    blocked = rec("auth.login_blocked", "ana", {"ip": "10.0.0.9"})
    n.on_audit(blocked)
    n.on_audit(blocked)  # o mesmo bloqueio de novo: não repete (dedupe de 15 min)
    n.on_audit(rec("run.requested", "ana", {"run": "r", "needs_approval": True}))  # fora do filtro
    await asyncio.sleep(0.05)
    await n.stop()
    events = [json.loads(req.content)["event"] for req in r.requests]
    assert events == ["login_blocked"]


async def test_canal_fora_do_ar_nao_trava_quem_audita() -> None:
    def slow(_req: httpx.Request) -> httpx.Response:
        time.sleep(0.2)
        return httpx.Response(500)

    ch = WebhookChannel("https://hooks.exemplo/x", None, 5, httpx.MockTransport(slow))
    n = Notifier([ch], frozenset({"security"}), translator())
    n.start()
    started = time.perf_counter()
    n.on_audit(rec("admin.host_key_forgotten", "adm", {"node": "db-01"}))
    assert time.perf_counter() - started < 0.05  # só enfileira
    await n.stop(drain_s=0.01)


# --- configuração ------------------------------------------------------------------------


def test_validacao_da_configuracao(tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text(TOKEN)
    NotifySettings(telegram_token_file=token, telegram_chat_id="-1001").validate()
    NotifySettings(telegram_token_file=token, telegram_chat_id="@meu_canal").validate()
    bad = [
        NotifySettings(telegram_chat_id="-1001"),  # sem token
        NotifySettings(telegram_token_file=token),  # sem chat
        NotifySettings(telegram_token_file=token, telegram_chat_id="1; drop"),
        NotifySettings(
            telegram_token_file=token, telegram_chat_id="1", telegram_api="http://api.exemplo"
        ),
        NotifySettings(events=frozenset({"approval", "alertas"})),
    ]
    for s in bad:
        with pytest.raises(ConfigError):
            s.validate()
    url = tmp_path / "url"
    url.write_text("http://hooks.exemplo/abc")
    with pytest.raises(ConfigError):  # URL de webhook só por https (fora de localhost)
        build_channels(NotifySettings(webhook_url_file=url))
    url.write_text("http://127.0.0.1:9000/hook")
    assert [c.name for c in build_channels(NotifySettings(webhook_url_file=url))] == ["webhook"]


# --- integrado: painel no ar, evento de auditoria vira mensagem -----------------------------


def test_painel_notifica_pela_auditoria(tmp_path: Path) -> None:
    token = tmp_path / "token"
    token.write_text(TOKEN + "\n")
    settings = Settings(
        data_dir=tmp_path / "data",
        inventory_path=EXAMPLES / "inventory.yaml",
        actions_path=EXAMPLES / "actions.yaml",
        credentials_path=tmp_path / "nao-existe.yaml",
        public_url=BASE,
        notify=NotifySettings(telegram_token_file=token, telegram_chat_id="42"),
    )
    r = Recorder()
    state = build_state(settings, notify_transport=r.transport())
    try:
        with TestClient(create_app(state=state), base_url="https://testserver"):
            state.audit.append(
                "run.requested",
                "ana",
                {
                    "run": "r9",
                    "action": "service-restart",
                    "risk": "high",
                    "targets": ["web-01"],
                    "needs_approval": True,
                },
            )
            deadline = time.monotonic() + 3
            while not r.requests and time.monotonic() < deadline:
                time.sleep(0.02)
        assert len(r.requests) == 1
        text = json.loads(r.requests[0].content)["text"]
        assert "Aprovação pendente" in text and f"{BASE}/#execucao=r9" in text
    finally:
        state.db.close()


def test_ouvinte_com_erro_nao_afeta_a_auditoria(tmp_path: Path) -> None:
    from obsmap.audit import AuditLog, verify

    log = AuditLog(tmp_path / "audit.log")

    def broken(_r: dict[str, Any]) -> None:
        raise RuntimeError("bug no ouvinte")

    log.listeners.append(broken)
    log.append("teste", "x")
    assert verify(log.path).ok


def test_cli_check_notify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OBSMAP_DATA_DIR", str(tmp_path))
    assert cli.main(["check-notify"]) == 1  # nenhum canal
    assert "nenhum canal" in capsys.readouterr().out

    url = tmp_path / "url"
    url.write_text("https://hooks.exemplo/abc")
    monkeypatch.setenv("OBSMAP_NOTIFY_WEBHOOK_URL_FILE", str(url))
    r = Recorder(lambda _req: httpx.Response(200))
    real = notify.build_channels
    monkeypatch.setattr(notify, "build_channels", lambda s: real(s, transport=r.transport()))
    assert cli.main(["check-notify"]) == 0
    out = capsys.readouterr().out
    assert "[webhook] ok" in out and json.loads(r.requests[0].content)["event"] == "test"
    assert "hooks.exemplo" not in out  # a URL (segredo) não aparece
