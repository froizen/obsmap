"""Middlewares: HTTPS obrigatório fora de localhost e cabeçalhos de segurança."""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from mapainfra.config import LOOPBACK_HOSTS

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
