"""Notificações do que só o obsmap sabe: aprovação pendente, resultado de runbook, segurança.

Alertas da infraestrutura ficam com quem já faz isso bem (Alertmanager, Zabbix); repetir
aqui só duplicaria mensagens. O obsmap avisa o que acontece dentro dele.

Desenho:
- As notificações nascem dos **registros de auditoria** (que já passaram pelo mascaramento
  de segredos). O texto nunca leva comando, parâmetros nem saída de execução.
- Só avisam, nunca agem: aprovar continua sendo no painel, com sessão e MFA. Um botão de
  "aprovar" no chat pularia o MFA para quem pegasse o celular ou o bot.
- Envio em segundo plano (fila limitada), com timeout e novas tentativas: Telegram ou webhook
  fora do ar nunca atrasa uma execução nem uma requisição.
- Token do bot e URL do webhook vêm de arquivos e nunca aparecem em log (erros de rede são
  registrados só pelo tipo, porque a mensagem do httpx inclui a URL com o token).
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

from obsmap.actions import Catalog
from obsmap.config import NotifySettings, https_or_loopback
from obsmap.datasources.http import make_client

log = logging.getLogger("obsmap.notify")

RISK = {"low": "baixo", "medium": "médio", "high": "alto"}
TARGET_STATUS = {
    "ok": "ok",
    "failed": "falhou",
    "timeout": "tempo esgotado",
    "cancelled": "cancelado",
    "refused": "recusado",
    "error": "erro",
    "truncated": "saída cortada",
}
FAILED_RUN = {"failed", "timeout", "error"}
QUEUE_SIZE = 200
DEDUPE_S = 15 * 60
# Teto geral: nenhuma origem (ex.: ataque gerando eventos) transforma o canal em spam.
MAX_PER_MINUTE = 20
BACKOFF_S = (1.0, 4.0)  # espera antes da 2ª e da 3ª tentativa
MAX_TEXT = 3500  # Telegram aceita 4096; sobra para título e link


@dataclass(frozen=True)
class Notification:
    kind: str  # approval | run | run_failed | security (filtro OBSMAP_NOTIFY_EVENTS)
    event: str  # nome estável para quem consome o webhook
    severity: str  # info | warning | critical
    title: str
    lines: list[str]
    url: str | None = None
    data: dict[str, Any] = field(default_factory=dict)
    dedupe_key: str | None = None

    def text(self) -> str:
        body = "\n".join([self.title, *self.lines])[:MAX_TEXT]
        return f"{body}\n{self.url}" if self.url else body


RunInfo = Callable[[str], dict[str, Any] | None]


class AuditTranslator:
    """Registro de auditoria -> notificações (zero, uma ou mais)."""

    def __init__(self, public_url: str, catalog: Catalog, run_info: RunInfo) -> None:
        self.base = public_url.rstrip("/")
        self.catalog = catalog
        self.run_info = run_info

    def node_url(self, node: str) -> str:
        return f"{self.base}/#no={node}"

    def run_url(self, run_id: str) -> str:
        return f"{self.base}/#execucao={run_id}"

    def _title(self, action_id: str) -> str:
        action = self.catalog.get(action_id)
        return action.title if action else action_id

    def translate(self, record: dict[str, Any]) -> list[Notification]:
        handler = getattr(self, "_" + str(record.get("event", "")).replace(".", "_"), None)
        if handler is None:
            return []
        data = record.get("data") or {}
        result: list[Notification] = handler(record.get("actor") or "?", data)
        return result

    # --- execuções -------------------------------------------------------------------------

    def _run_requested(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        if not d.get("needs_approval"):
            return []
        targets = ", ".join(d.get("targets") or [])
        return [
            Notification(
                kind="approval",
                event="approval_pending",
                severity="warning",
                title=f"Aprovação pendente: {self._title(str(d.get('action')))}",
                lines=[
                    f"{actor} pediu em {targets} (risco {RISK.get(d.get('risk', ''), '?')}).",
                    "Precisa de outra pessoa: aprove ou rejeite no painel.",
                ],
                url=self.run_url(str(d.get("run"))),
                data={
                    "run": d.get("run"),
                    "action": d.get("action"),
                    "requester": actor,
                    "targets": d.get("targets") or [],
                    "risk": d.get("risk"),
                },
            )
        ]

    def _run_finished(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        run_id = str(d.get("run"))
        info = self.run_info(run_id) or {}
        action_id = str(info.get("action", "?"))
        targets = d.get("targets") or []
        out: list[Notification] = []
        for t in targets:
            if t.get("status") == "refused":  # chave de host diferente da registrada
                node = str(t.get("node"))
                out.append(
                    Notification(
                        kind="security",
                        event="host_key_mismatch",
                        severity="critical",
                        title=f"Chave SSH de {node} diferente da registrada",
                        lines=[
                            "A conexão foi recusada antes de enviar qualquer credencial.",
                            "Pode ser ataque (MITM) ou o nó foi reinstalado. Confira antes de "
                            "esquecer a chave no painel.",
                        ],
                        url=self.node_url(node),
                        data={"node": node, "run": run_id},
                        dedupe_key=f"hostkey:{node}",
                    )
                )
        status = str(d.get("status"))
        summary = [
            f"{t.get('node')}: {TARGET_STATUS.get(t.get('status'), t.get('status'))}"
            for t in targets
        ]
        base = {
            "run": run_id,
            "action": action_id,
            "requester": actor,
            "targets": [t.get("node") for t in targets],
            "status": status,
        }
        if status in FAILED_RUN:
            out.append(
                Notification(
                    kind="run_failed",
                    event="run_failed",
                    severity="critical",
                    title=f"Runbook falhou: {self._title(action_id)}",
                    lines=[f"Pedido por {actor}.", *summary],
                    url=self.run_url(run_id),
                    data=base,
                )
            )
        elif status == "succeeded":
            action = self.catalog.get(action_id)
            if action is None or action.verify is None:  # com verify, avisa no run.verified
                out.append(
                    Notification(
                        kind="run",
                        event="run_succeeded",
                        severity="info",
                        title=f"Runbook concluído: {self._title(action_id)}",
                        lines=[f"Pedido por {actor}.", *summary],
                        url=self.run_url(run_id),
                        data=base,
                    )
                )
        return out

    def _run_verified(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        run_id = str(d.get("run"))
        result = str(d.get("result"))
        info = self.run_info(run_id) or {}
        action_id = str(info.get("action", "?"))
        nodes: dict[str, str] = d.get("nodes") or {}
        targets = info.get("targets") or list(nodes)
        where = ", ".join(targets)
        data = {
            "run": run_id,
            "action": action_id,
            "requester": actor,
            "targets": targets,
            "result": result,
            "elapsed_s": d.get("elapsed_s"),
        }
        title = self._title(action_id)
        if result == "passed":
            return [
                Notification(
                    kind="run",
                    event="run_verified",
                    severity="info",
                    title=f"Voltou a verde: {title}",
                    lines=[f"{where} normalizou em {d.get('elapsed_s')} s (pedido por {actor})."],
                    url=self.run_url(run_id),
                    data=data,
                )
            ]
        if result in {"failed", "error"}:
            state = [f"{n}: {s}" for n, s in sorted(nodes.items())]
            reason = (
                f"O runbook rodou, mas {where} não normalizou em {d.get('timeout_s')} s."
                if result == "failed"
                else "O runbook rodou, mas a fonte de dados falhou na verificação."
            )
            return [
                Notification(
                    kind="run_failed",
                    event="verify_failed" if result == "failed" else "verify_error",
                    severity="critical",
                    title=f"Não normalizou: {title}",
                    lines=[reason, *state, f"Pedido por {actor}."],
                    url=self.node_url(targets[0]) if len(targets) == 1 else self.run_url(run_id),
                    data=data,
                )
            ]
        return []  # sem fonte de dados, cancelada ou interrompida: nada a avisar

    # --- segurança ---------------------------------------------------------------------------

    def _auth_login_blocked(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        return [
            Notification(
                kind="security",
                event="login_blocked",
                severity="warning",
                title="Login bloqueado por excesso de tentativas",
                lines=[f"Usuário {actor}, IP {d.get('ip')}."],
                data={"user": actor, "ip": d.get("ip")},
                # por IP: trocar o nome de usuário a cada tentativa não gera aviso novo
                dedupe_key=f"login_blocked:{d.get('ip')}",
            )
        ]

    def _admin_user_created(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        user = d.get("user")
        name, role = (
            (user.get("username"), user.get("role"))
            if isinstance(user, dict)
            else (user, d.get("role"))
        )
        if role != "admin":
            return []
        return [self._new_admin(actor, str(name), "criou o admin")]

    def _admin_user_updated(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        if (d.get("changes") or {}).get("role") != "admin":
            return []
        return [self._new_admin(actor, str(d.get("user")), "promoveu a admin")]

    def _new_admin(self, actor: str, name: str, verb: str) -> Notification:
        return Notification(
            kind="security",
            event="admin_granted",
            severity="warning",
            title="Novo admin no obsmap",
            lines=[f"{actor} {verb} {name}."],
            url=f"{self.base}/",
            data={"by": actor, "user": name},
        )

    def _admin_host_key_forgotten(self, actor: str, d: dict[str, Any]) -> list[Notification]:
        node = str(d.get("node"))
        return [
            Notification(
                kind="security",
                event="host_key_forgotten",
                severity="warning",
                title=f"Chave SSH de {node} esquecida",
                lines=[
                    f"{actor} apagou a chave registrada; a próxima conexão aceita a chave "
                    "que o nó apresentar."
                ],
                url=self.node_url(node),
                data={"by": actor, "node": node},
            )
        ]


# --- canais ------------------------------------------------------------------------------


class DeliveryError(Exception):
    def __init__(self, reason: str, retryable: bool, retry_after: float | None = None) -> None:
        super().__init__(reason)
        self.retryable = retryable
        self.retry_after = retry_after


class Channel(Protocol):
    name: str

    async def send(self, n: Notification) -> None: ...

    async def aclose(self) -> None: ...


def _http_error(exc: httpx.HTTPError) -> DeliveryError:
    # só o tipo: a mensagem do httpx traz a URL (com o token do bot / segredo do webhook)
    return DeliveryError(type(exc).__name__, retryable=True)


class TelegramChannel:
    name = "telegram"

    def __init__(
        self,
        token: str,
        chat_id: str,
        api: str,
        timeout_s: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._token = token
        self.chat_id = chat_id
        self._client = make_client(api, {}, timeout_s, True, None, transport)

    def render(self, n: Notification) -> str:
        e = html.escape
        body = "\n".join(e(line) for line in n.lines)[:MAX_TEXT]
        text = f"<b>{e(n.title)}</b>\n{body}"
        if n.url:
            text += f'\n<a href="{e(n.url, quote=True)}">Abrir no obsmap</a>'
        return text

    async def send(self, n: Notification) -> None:
        payload = {
            "chat_id": self.chat_id,
            "text": self.render(n),
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        try:
            resp = await self._client.post(f"/bot{self._token}/sendMessage", json=payload)
        except httpx.HTTPError as exc:
            raise _http_error(exc) from None
        if resp.status_code == 200:
            return
        try:
            body = resp.json()
        except ValueError:
            body = {}
        desc = str(body.get("description", ""))[:200]
        if resp.status_code == 429:
            after = (body.get("parameters") or {}).get("retry_after")
            wait = float(after) if isinstance(after, int | float) else 5.0
            raise DeliveryError("HTTP 429", True, min(max(wait, 0.0), 60.0))
        raise DeliveryError(f"HTTP {resp.status_code}: {desc}", resp.status_code >= 500)

    async def aclose(self) -> None:
        await self._client.aclose()


class WebhookChannel:
    """POST JSON. Campo `text` pronto para Slack/Mattermost; o resto para automações."""

    name = "webhook"

    def __init__(
        self,
        url: str,
        secret: bytes | None,
        timeout_s: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._url = url
        self._secret = secret
        self._client = make_client("", {}, timeout_s, True, None, transport)

    def payload(self, n: Notification) -> dict[str, Any]:
        return {
            "source": "obsmap",
            "kind": n.kind,
            "event": n.event,
            "severity": n.severity,
            "title": n.title,
            "lines": n.lines,
            "url": n.url,
            "text": n.text(),
            "data": n.data,
            "ts": int(time.time()),
        }

    def sign(self, body: bytes, ts: str) -> str:
        assert self._secret is not None
        mac = hmac.new(self._secret, ts.encode() + b"." + body, hashlib.sha256)
        return "sha256=" + mac.hexdigest()

    async def send(self, n: Notification) -> None:
        body = json.dumps(self.payload(n), ensure_ascii=False).encode()
        headers = {"Content-Type": "application/json", "User-Agent": "obsmap"}
        if self._secret:
            ts = str(int(time.time()))
            headers["X-Obsmap-Timestamp"] = ts
            headers["X-Obsmap-Signature"] = self.sign(body, ts)
        try:
            # stream: a resposta do destino nem é lida (não importa o tamanho dela)
            async with self._client.stream("POST", self._url, content=body, headers=headers) as r:
                status = r.status_code
        except httpx.HTTPError as exc:
            raise _http_error(exc) from None
        if 200 <= status < 300:
            return
        raise DeliveryError(f"HTTP {status}", status == 429 or status >= 500)

    async def aclose(self) -> None:
        await self._client.aclose()


def build_channels(
    settings: NotifySettings, transport: httpx.AsyncBaseTransport | None = None
) -> list[Channel]:
    channels: list[Channel] = []
    if settings.telegram_token_file is not None:
        token = settings.telegram_token_file.read_text("utf-8").strip()
        channels.append(
            TelegramChannel(
                token,
                settings.telegram_chat_id,
                settings.telegram_api,
                settings.timeout_s,
                transport,
            )
        )
    if settings.webhook_url_file is not None:
        url = settings.webhook_url_file.read_text("utf-8").strip()
        https_or_loopback(url, "URL do webhook (OBSMAP_NOTIFY_WEBHOOK_URL_FILE)")
        secret = (
            settings.webhook_secret_file.read_bytes().strip()
            if settings.webhook_secret_file is not None
            else None
        )
        channels.append(WebhookChannel(url, secret, settings.timeout_s, transport))
    return channels


# --- entrega -----------------------------------------------------------------------------


class Notifier:
    def __init__(
        self,
        channels: list[Channel],
        events: frozenset[str],
        translator: AuditTranslator,
        counter: Any = None,  # contador OTel obsmap.notifications (opcional)
    ) -> None:
        self.channels = channels
        self.events = events
        self.translator = translator
        self.counter = counter
        self._loop: asyncio.AbstractEventLoop | None = None
        self._queue: asyncio.Queue[Notification] | None = None
        self._task: asyncio.Task[None] | None = None
        self._last: dict[str, float] = {}
        self._recent: list[float] = []  # instantes dos últimos envios aceitos (teto/minuto)

    # Chamado pela auditoria, de qualquer thread (rotas síncronas rodam num pool de threads).
    def on_audit(self, record: dict[str, Any]) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            notes = self.translator.translate(record)
        except Exception:  # notificação nunca derruba quem gravou a auditoria
            log.exception("falha ao montar notificação", extra={"event": record.get("event")})
            return
        for n in notes:
            if n.kind in self.events:
                loop.call_soon_threadsafe(self._enqueue, n)

    def _enqueue(self, n: Notification) -> None:
        assert self._queue is not None
        now = time.monotonic()
        if n.dedupe_key:
            last = self._last.get(n.dedupe_key)
            if last is not None and now - last < DEDUPE_S:
                return
            self._last[n.dedupe_key] = now
            if len(self._last) > 10_000:  # limita a memória
                self._last = {k: t for k, t in self._last.items() if now - t < DEDUPE_S}
        self._recent = [t for t in self._recent if now - t < 60]
        if len(self._recent) >= MAX_PER_MINUTE:
            self._count("all", "dropped")
            log.warning("limite de notificações por minuto; descartada", extra={"event": n.event})
            return
        self._recent.append(now)
        try:
            self._queue.put_nowait(n)
        except asyncio.QueueFull:
            self._count("all", "dropped")
            log.warning("fila de notificações cheia; descartada", extra={"event": n.event})

    def start(self) -> None:
        self._loop = asyncio.get_running_loop()
        self._queue = asyncio.Queue(QUEUE_SIZE)
        self._task = asyncio.create_task(self._worker(), name="obsmap-notify")

    async def stop(self, drain_s: float = 5.0) -> None:
        if self._task is not None and self._queue is not None:
            try:
                async with asyncio.timeout(drain_s):
                    await self._queue.join()
            except TimeoutError:
                log.warning("notificações pendentes descartadas no desligamento")
            self._task.cancel()
        self._loop = None
        for ch in self.channels:
            await ch.aclose()

    async def _worker(self) -> None:
        assert self._queue is not None
        while True:
            n = await self._queue.get()
            try:
                for ch in self.channels:
                    await self.deliver(ch, n)
            finally:
                self._queue.task_done()

    async def deliver(self, ch: Channel, n: Notification) -> str:
        """Entrega com até 3 tentativas. Devolve "ok" ou o motivo da falha (sem segredos)."""
        attempts = len(BACKOFF_S) + 1
        for attempt in range(attempts):
            try:
                await ch.send(n)
            except DeliveryError as exc:
                if not exc.retryable or attempt == attempts - 1:
                    self._count(ch.name, "failed")
                    log.warning(
                        "notificação não entregue",
                        extra={"channel": ch.name, "event": n.event, "reason": str(exc)},
                    )
                    return str(exc)
                wait = exc.retry_after if exc.retry_after is not None else BACKOFF_S[attempt]
                await asyncio.sleep(wait)
            else:
                self._count(ch.name, "ok")
                return "ok"
        return "?"  # inalcançável

    def _count(self, channel: str, result: str) -> None:
        if self.counter is not None:
            self.counter.add(1, {"channel": channel, "result": result})


def sample_notification(public_url: str) -> Notification:
    return Notification(
        kind="test",
        event="test",
        severity="info",
        title="obsmap: teste de notificação",
        lines=["Se você está lendo isto, o canal está configurado."],
        url=public_url.rstrip("/") + "/",
    )
