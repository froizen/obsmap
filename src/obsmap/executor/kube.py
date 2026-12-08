"""Cliente mínimo da API do Kubernetes, só para as operações dos runbooks.

São três operações fixas, cada uma uma chamada conhecida (nada de comando livre):
- rollout restart: PATCH na anotação `kubectl.kubernetes.io/restartedAt` do template,
  igual ao `kubectl rollout restart`;
- escalar: PATCH no subrecurso `/scale`;
- recriar pod: DELETE no pod, com pré-condição de UID (apaga exatamente o pod conferido).

Sem a biblioteca `kubernetes` (grande, e aqui bastam poucos endpoints): httpx, que o projeto
já usa. Segurança:
- TLS sempre verificado (CA do cluster ou do sistema), sem redirecionamento;
- o token é lido do arquivo a cada operação (tokens de ServiceAccount de curta duração são
  renovados no arquivo) e nunca vai para log, auditoria ou navegador;
- namespace e nomes são validados (regra DNS do Kubernetes) antes de entrar na URL.
"""

from __future__ import annotations

import asyncio
import logging
import re
import ssl
import time
from datetime import UTC, datetime
from typing import Any, Literal
from urllib.parse import quote

import httpx

from obsmap.credentials import KubernetesCredential
from obsmap.executor.base import CREDENTIAL_UNREADABLE, TargetResult
from obsmap.kubernetes import Workload

log = logging.getLogger("obsmap.kube")

WorkloadKind = Literal["deployment", "statefulset", "daemonset"]
RESTARTED_AT = "kubectl.kubernetes.io/restartedAt"
MAX_MESSAGE = 300  # trecho da mensagem de erro da API mostrado ao operador

_RESOURCE: dict[str, str] = {
    "deployment": "deployments",
    "statefulset": "statefulsets",
    "daemonset": "daemonsets",
}
# Dono (ownerReferences.kind) -> tipo de workload no painel.
_OWNER_KIND: dict[str, WorkloadKind] = {
    "Deployment": "deployment",
    "StatefulSet": "statefulset",
    "DaemonSet": "daemonset",
}
_NAMESPACE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_NAME = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")

_STATUS_MESSAGES = {
    401: "token recusado pelo cluster",
    403: "sem permissão no cluster (RBAC da ServiceAccount)",
    404: "não encontrado no cluster",
    409: "conflito no cluster (o objeto mudou; tente de novo)",
    422: "pedido recusado pelo cluster",
}


class KubeApiError(Exception):
    """Falha numa chamada à API, com mensagem que pode ir para o operador."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _check(value: str, pattern: re.Pattern[str], what: str) -> str:
    if not pattern.fullmatch(value):
        raise KubeApiError(f"{what} inválido")
    return quote(value, safe="")


def _error(resp: httpx.Response) -> KubeApiError:
    base = _STATUS_MESSAGES.get(
        resp.status_code, f"erro da API do cluster (HTTP {resp.status_code})"
    )
    try:
        body = resp.json()
        detail = str(body.get("message") or "") if isinstance(body, dict) else ""
    except ValueError:
        detail = ""
    detail = detail[:MAX_MESSAGE]
    return KubeApiError(f"{base}: {detail}" if detail else base, resp.status_code)


class KubeApi:
    def __init__(
        self,
        credential: KubernetesCredential,
        timeout_s: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.credential = credential
        self.timeout_s = timeout_s
        self.transport = transport  # testes injetam um MockTransport

    def _client(self) -> httpx.AsyncClient:
        cred = self.credential
        try:
            token = cred.read_token()
            verify: ssl.SSLContext | bool = (
                ssl.create_default_context(cafile=str(cred.ca_file)) if cred.ca_file else True
            )
        except (OSError, ssl.SSLError) as exc:
            # o caminho do arquivo fica só no log do servidor
            log.error("falha ao ler credencial do cluster", extra={"error": str(exc)})
            raise KubeApiError(CREDENTIAL_UNREADABLE) from None
        if not token:
            log.error("token do cluster vazio", extra={"server": cred.server})
            raise KubeApiError(CREDENTIAL_UNREADABLE)
        return httpx.AsyncClient(
            base_url=cred.server.rstrip("/"),
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
            verify=verify,
            timeout=self.timeout_s,
            follow_redirects=False,
            transport=self.transport,
        )

    async def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        content_type: str = "application/json",
    ) -> dict[str, Any]:
        async with self._client() as client:
            try:
                resp = await client.request(
                    method,
                    path,
                    json=body,
                    headers={"Content-Type": content_type} if body is not None else None,
                )
            except httpx.HTTPError as exc:
                log.warning("falha ao falar com a API do cluster", extra={"error": repr(exc)})
                raise KubeApiError(
                    f"falha ao falar com a API do cluster ({type(exc).__name__})"
                ) from None
        if resp.status_code >= 300:
            raise _error(resp)
        try:
            data = resp.json()
        except ValueError:
            raise KubeApiError("resposta inválida da API do cluster") from None
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _workload_path(namespace: str, kind: str, name: str) -> str:
        if kind not in _RESOURCE:
            raise KubeApiError("tipo de workload inválido")
        ns = _check(namespace, _NAMESPACE, "namespace")
        nm = _check(name, _NAME, "nome")
        return f"/apis/apps/v1/namespaces/{ns}/{_RESOURCE[kind]}/{nm}"

    # --- operações ----------------------------------------------------------------------

    async def rollout_restart(self, namespace: str, kind: str, name: str, at: str) -> None:
        """Novo valor da anotação no template: o controlador troca os pods aos poucos."""
        patch = {"spec": {"template": {"metadata": {"annotations": {RESTARTED_AT: at}}}}}
        await self._request(
            "PATCH",
            self._workload_path(namespace, kind, name),
            patch,
            "application/strategic-merge-patch+json",
        )

    async def scale(self, namespace: str, kind: str, name: str, replicas: int) -> int | None:
        """Ajusta as réplicas; devolve quantas havia antes (None se a API não disse)."""
        if kind == "daemonset":
            raise KubeApiError("DaemonSet não escala: roda um pod por nó")
        path = self._workload_path(namespace, kind, name) + "/scale"
        current = await self._request("GET", path)
        before = current.get("spec", {}).get("replicas")
        await self._request(
            "PATCH", path, {"spec": {"replicas": replicas}}, "application/merge-patch+json"
        )
        return before if isinstance(before, int) else None

    async def pod(self, namespace: str, name: str) -> dict[str, Any]:
        ns = _check(namespace, _NAMESPACE, "namespace")
        return await self._request(
            "GET", f"/api/v1/namespaces/{ns}/pods/{_check(name, _NAME, 'pod')}"
        )

    async def controller_of(self, namespace: str, pod: dict[str, Any]) -> tuple[str, str] | None:
        """Workload dono do pod, pela API (pod -> ReplicaSet -> Deployment). None: pod solto."""
        owner = _controller(pod)
        if owner is None:
            return None
        kind, name = owner
        if kind == "ReplicaSet":
            ns = _check(namespace, _NAMESPACE, "namespace")
            rs = await self._request(
                "GET", f"/apis/apps/v1/namespaces/{ns}/replicasets/{_check(name, _NAME, 'nome')}"
            )
            owner = _controller(rs)
            if owner is None or owner[0] != "Deployment":
                return None
            kind, name = owner
        if kind not in _OWNER_KIND:
            return None
        return _OWNER_KIND[kind], name

    async def delete_pod(self, namespace: str, name: str, uid: str) -> None:
        """Apaga o pod só se ainda for o mesmo (UID): o controlador cria outro no lugar."""
        ns = _check(namespace, _NAMESPACE, "namespace")
        await self._request(
            "DELETE",
            f"/api/v1/namespaces/{ns}/pods/{_check(name, _NAME, 'pod')}",
            {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}},
        )


def _controller(obj: dict[str, Any]) -> tuple[str, str] | None:
    refs = obj.get("metadata", {}).get("ownerReferences") or []
    for ref in refs:
        if isinstance(ref, dict) and ref.get("controller") is True:
            kind, name = ref.get("kind"), ref.get("name")
            if isinstance(kind, str) and isinstance(name, str):
                return kind, name
    return None


class KubeRunner:
    """Executa uma operação de runbook num workload e devolve o resultado como o SSH/WinRM."""

    def __init__(self, timeout_s: float = 15.0, transport: httpx.AsyncBaseTransport | None = None):
        self.timeout_s = timeout_s
        self.transport = transport

    async def run(
        self,
        workload: Workload,
        credential: KubernetesCredential,
        operation: str,
        values: dict[str, str],
        timeout_s: int,
    ) -> TargetResult:
        started = time.monotonic()

        def result(**kw: Any) -> TargetResult:
            ms = int((time.monotonic() - started) * 1000)
            return TargetResult(node=workload.id, duration_ms=ms, **kw)

        api = KubeApi(credential, min(self.timeout_s, timeout_s), self.transport)
        ns, kind, name = workload.namespace, workload.kind, workload.name
        ref = f"{kind}/{name}"
        try:
            async with asyncio.timeout(timeout_s):
                if operation == "rollout-restart":
                    at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
                    await api.rollout_restart(ns, kind, name, at)
                    out = f"{ref} reiniciado (rollout restart em {at}); pods trocados aos poucos"
                elif operation == "scale":
                    replicas = int(values["replicas"])
                    before = await api.scale(ns, kind, name, replicas)
                    was = "?" if before is None else str(before)
                    out = f"{ref} escalado: {was} -> {replicas} réplica(s)"
                elif operation == "delete-pod":
                    pod_name = values["pod"]
                    pod = await api.pod(ns, pod_name)
                    owner = await api.controller_of(ns, pod)
                    if owner != (kind, name):
                        # o retrato do Prometheus disse uma coisa, a API diz outra: não apaga
                        return result(
                            status="refused",
                            error=f"segundo a API, o pod {pod_name} não pertence a {ref}",
                        )
                    uid = pod.get("metadata", {}).get("uid")
                    if not isinstance(uid, str) or not uid:
                        return result(status="error", error="pod sem UID na resposta da API")
                    await api.delete_pod(ns, pod_name, uid)
                    out = f"pod {pod_name} apagado; o controlador de {ref} cria outro no lugar"
                else:
                    return result(status="error", error=f"operação desconhecida: {operation}")
        except TimeoutError:
            return result(status="timeout", error="tempo esgotado falando com a API do cluster")
        except KubeApiError as exc:
            return result(status="error", error=exc.message)
        log.info(
            "operação no cluster",
            extra={"workload": workload.id, "operation": operation},
        )
        return result(status="ok", exit_code=0, stdout=out + "\n")
