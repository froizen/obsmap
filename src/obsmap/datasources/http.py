"""Cliente HTTP comum das fontes de dados: TLS, timeout, sem redirect, resposta limitada."""

from __future__ import annotations

import json
import ssl
from pathlib import Path
from typing import Any

import httpx

from obsmap.datasources.base import DatasourceError

MAX_RESPONSE_BYTES = 8 * 1024 * 1024


def make_client(
    base_url: str,
    headers: dict[str, str],
    timeout_s: float,
    verify_tls: bool,
    ca_file: Path | None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> httpx.AsyncClient:
    verify: ssl.SSLContext | bool = verify_tls
    if ca_file and verify_tls:
        verify = ssl.create_default_context(cafile=str(ca_file))
    return httpx.AsyncClient(
        base_url=base_url,
        headers=headers,
        timeout=timeout_s,
        verify=verify,
        follow_redirects=False,  # redirecionar levaria o token para outro host
        transport=transport,
    )


async def request_json(client: httpx.AsyncClient, method: str, path: str, **kwargs: Any) -> Any:
    """Faz a requisição e devolve o JSON, com corpo limitado a MAX_RESPONSE_BYTES."""
    try:
        async with client.stream(method, path, **kwargs) as resp:
            if resp.status_code != 200:
                raise DatasourceError(f"HTTP {resp.status_code} em {path}")
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_RESPONSE_BYTES:
                    raise DatasourceError(f"resposta de {path} grande demais")
    except httpx.HTTPError as exc:
        raise DatasourceError(f"{type(exc).__name__} em {path}") from exc
    try:
        return json.loads(body)
    except ValueError as exc:
        raise DatasourceError(f"JSON inválido em {path}") from exc
