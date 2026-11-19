"""Middlewares: HTTPS obrigatório fora de localhost e cabeçalhos de segurança."""

from __future__ import annotations

import logging
import time

from opentelemetry.trace import SpanKind, Status, StatusCode
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mapainfra.config import LOOPBACK_HOSTS
from mapainfra.telemetry import Telemetry

access_log = logging.getLogger("mapainfra.access")

CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'none'",
        "form-action 'self'",
        "frame-ancestors 'none'",
    ]
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
}


def is_loopback(request: Request) -> bool:
    client = request.client.host if request.client else ""
    host = (request.url.hostname or "").strip("[]")
    return client in LOOPBACK_HOSTS and host in LOOPBACK_HOSTS


class HTTPSOnlyMiddleware(BaseHTTPMiddleware):
    """Recusa HTTP puro, exceto quando cliente e Host são loopback (desenvolvimento local).

    Atrás de proxy TLS, rode o uvicorn com --proxy-headers e --forwarded-allow-ips
    para que o esquema https chegue aqui.
    """

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if request.url.scheme != "https" and not is_loopback(request):
            return JSONResponse({"detail": "HTTPS obrigatório"}, status_code=400)
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.scheme == "https":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response


class TelemetryMiddleware:
    """Span + métrica + log por requisição (ASGI puro, para ler a rota já resolvida).

    O rótulo é o *template* da rota (`/api/runs/{run_id}`), nunca o caminho bruto,
    para não explodir a cardinalidade das métricas.
    """

    def __init__(self, app: ASGIApp, telemetry: Telemetry) -> None:
        self.app = app
        self.telemetry = telemetry

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        method = scope["method"]
        status = 500
        started = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        with self.telemetry.tracer.start_as_current_span(
            f"{method} request", kind=SpanKind.SERVER, attributes={"http.request.method": method}
        ) as span:
            try:
                await self.app(scope, receive, send_wrapper)
            finally:
                elapsed = time.perf_counter() - started
                route_obj = scope.get("route")
                route = getattr(route_obj, "path", None) or _static_route(scope.get("path", ""))
                span.update_name(f"{method} {route}")
                span.set_attribute("http.route", route)
                span.set_attribute("http.response.status_code", status)
                if status >= 500:
                    span.set_status(Status(StatusCode.ERROR))
                attrs = {
                    "http.request.method": method,
                    "http.route": route,
                    "http.response.status_code": status,
                }
                self.telemetry.http_duration.record(elapsed, attrs)
                access_log.info(
                    "request",
                    extra={
                        "method": method,
                        "route": route,
                        "status": status,
                        "duration_ms": round(elapsed * 1000, 1),
                        "client": (scope.get("client") or ("", 0))[0],
                    },
                )


def _static_route(path: str) -> str:
    return "/static/*" if path.startswith("/static/") else "unmatched"
