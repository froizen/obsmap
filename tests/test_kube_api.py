from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from obsmap.credentials import Credentials, KubernetesCredential
from obsmap.executor.base import CREDENTIAL_UNREADABLE
from obsmap.executor.kube import RESTARTED_AT, KubeApi, KubeApiError
from obsmap.inventory import Inventory

SERVER = "https://k8s.exemplo.interno:6443"
TOKEN = "token-de-teste-nao-e-segredo"


def _cred(tmp_path: Path, token: str = TOKEN) -> KubernetesCredential:
    f = tmp_path / "token"
    f.write_text(token + "\n", encoding="utf-8")
    return KubernetesCredential(type="kubernetes", server=SERVER, token_file=f)


class FakeApi:
    """Responde como a API do Kubernetes e guarda cada pedido."""

    def __init__(self, objects: dict[str, Any] | None = None, status: int = 200) -> None:
        self.objects = objects or {}
        self.status = status
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.status != 200:
            return httpx.Response(self.status, json={"kind": "Status", "message": "negado"})
        path = request.url.path
        if request.method == "GET":
            if path not in self.objects:
                return httpx.Response(404, json={"kind": "Status", "message": "not found"})
            return httpx.Response(200, json=self.objects[path])
        return httpx.Response(200, json={"kind": "Status", "status": "Success"})

    def api(self, cred: KubernetesCredential) -> KubeApi:
        return KubeApi(cred, transport=httpx.MockTransport(self.handler))


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_rollout_restart_faz_patch_na_anotacao(tmp_path: Path) -> None:
    fake = FakeApi()
    run(
        fake.api(_cred(tmp_path)).rollout_restart(
            "loja", "deployment", "checkout", "2026-12-08T10:00:00Z"
        )
    )
    (req,) = fake.requests
    assert req.method == "PATCH"
    assert req.url.path == "/apis/apps/v1/namespaces/loja/deployments/checkout"
    assert req.headers["content-type"] == "application/strategic-merge-patch+json"
    assert req.headers["authorization"] == f"Bearer {TOKEN}"
    body = json.loads(req.content)
    assert (
        body["spec"]["template"]["metadata"]["annotations"][RESTARTED_AT] == "2026-12-08T10:00:00Z"
    )


def test_scale_le_antes_e_ajusta(tmp_path: Path) -> None:
    path = "/apis/apps/v1/namespaces/loja/statefulsets/redis/scale"
    fake = FakeApi({path: {"spec": {"replicas": 3}}})
    before = run(fake.api(_cred(tmp_path)).scale("loja", "statefulset", "redis", 5))
    assert before == 3
    get, patch = fake.requests
    assert get.method == "GET" and patch.method == "PATCH" and patch.url.path == path
    assert patch.headers["content-type"] == "application/merge-patch+json"
    assert json.loads(patch.content) == {"spec": {"replicas": 5}}


def test_daemonset_nao_escala(tmp_path: Path) -> None:
    fake = FakeApi()
    with pytest.raises(KubeApiError, match="DaemonSet"):
        run(fake.api(_cred(tmp_path)).scale("loja", "daemonset", "fluent-bit", 2))
    assert fake.requests == []


def _owned(kind: str, name: str) -> dict[str, Any]:
    return {"metadata": {"ownerReferences": [{"kind": kind, "name": name, "controller": True}]}}


def test_dono_do_pod_segue_replicaset_ate_deployment(tmp_path: Path) -> None:
    fake = FakeApi(
        {
            "/apis/apps/v1/namespaces/loja/replicasets/checkout-7d9f": _owned(
                "Deployment", "checkout"
            )
        }
    )
    api = fake.api(_cred(tmp_path))
    assert run(api.controller_of("loja", _owned("ReplicaSet", "checkout-7d9f"))) == (
        "deployment",
        "checkout",
    )
    assert run(api.controller_of("loja", _owned("StatefulSet", "redis"))) == (
        "statefulset",
        "redis",
    )
    assert run(api.controller_of("loja", {"metadata": {}})) is None  # pod solto
    assert run(api.controller_of("loja", _owned("Job", "backup"))) is None


def test_delete_pod_com_precondicao_de_uid(tmp_path: Path) -> None:
    fake = FakeApi()
    run(fake.api(_cred(tmp_path)).delete_pod("loja", "checkout-7d9f-abcde", "uid-1"))
    (req,) = fake.requests
    assert req.method == "DELETE"
    assert req.url.path == "/api/v1/namespaces/loja/pods/checkout-7d9f-abcde"
    assert json.loads(req.content)["preconditions"] == {"uid": "uid-1"}


@pytest.mark.parametrize("ns, name", [("../kube-system", "x"), ("loja", "a/b"), ("Loja", "x")])
def test_nomes_invalidos_nao_viram_url(tmp_path: Path, ns: str, name: str) -> None:
    fake = FakeApi()
    with pytest.raises(KubeApiError, match="inválido"):
        run(fake.api(_cred(tmp_path)).rollout_restart(ns, "deployment", name, "t"))
    assert fake.requests == []


@pytest.mark.parametrize(
    "status, msg",
    [(401, "token recusado"), (403, "RBAC"), (404, "não encontrado"), (500, "HTTP 500")],
)
def test_erros_da_api_viram_mensagem_legivel(tmp_path: Path, status: int, msg: str) -> None:
    fake = FakeApi(status=status)
    with pytest.raises(KubeApiError, match=msg) as exc:
        run(fake.api(_cred(tmp_path)).rollout_restart("loja", "deployment", "checkout", "t"))
    assert exc.value.status == status
    assert "negado" in exc.value.message


def test_token_ilegivel_nao_revela_caminho(tmp_path: Path) -> None:
    cred = KubernetesCredential(type="kubernetes", server=SERVER, token_file=tmp_path / "nada")
    with pytest.raises(KubeApiError) as exc:
        run(FakeApi().api(cred).rollout_restart("loja", "deployment", "checkout", "t"))
    assert exc.value.message == CREDENTIAL_UNREADABLE


def test_token_vazio_recusado(tmp_path: Path) -> None:
    with pytest.raises(KubeApiError):
        run(FakeApi().api(_cred(tmp_path, "")).rollout_restart("loja", "deployment", "x", "t"))


def test_falha_de_rede(tmp_path: Path) -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("recusada")

    api = KubeApi(_cred(tmp_path), transport=httpx.MockTransport(boom))
    with pytest.raises(KubeApiError, match="ConnectError"):
        run(api.rollout_restart("loja", "deployment", "checkout", "t"))


def test_credencial_exige_https_e_esconde_token(tmp_path: Path) -> None:
    raw = {"type": "kubernetes", "server": SERVER, "token_file": str(tmp_path / "t")}
    creds = Credentials.model_validate({"credentials": {"k8s-demo": raw}})
    cred = creds.get("k8s-demo")
    assert isinstance(cred, KubernetesCredential)
    assert TOKEN not in repr(cred) and "token" not in repr(cred)
    for bad in ("http://k8s:6443", "https://user@k8s:6443", "k8s:6443"):
        with pytest.raises(ValidationError):
            KubernetesCredential.model_validate({**raw, "server": bad})
    with pytest.raises(ValidationError):
        KubernetesCredential.model_validate({**raw, "verify_tls": False})


def test_cluster_aceita_credencial() -> None:
    inv = Inventory.model_validate(
        {
            "groups": {"web": {}},
            "clusters": [{"name": "k8s-demo", "namespaces": {"loja": "web"}, "credential": "k8s"}],
        }
    )
    assert inv.clusters[0].credential == "k8s"
