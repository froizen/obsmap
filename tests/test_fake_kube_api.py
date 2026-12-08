"""A API Kubernetes falsa do tutorial conversa com o executor real (HTTPS verificado de verdade)."""

from __future__ import annotations

import importlib.util
import sys
import threading
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from obsmap.credentials import KubernetesCredential
from obsmap.executor.kube import KubeRunner
from obsmap.kubernetes import Workload

ROOT = Path(__file__).parent.parent


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / f"tools/{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def cluster(tmp_path: Path) -> Iterator[dict[str, Any]]:
    prom = _load("fake_prometheus")
    prom.reset()
    prom.K8S_HEAL_S = 0  # sara na hora: o teste não espera
    api = _load("fake_kube_api")
    ca = tmp_path / "ca.pem"
    server = api.serve("127.0.0.1", 0, ca)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    cred = KubernetesCredential(
        type="kubernetes",
        server=f"https://127.0.0.1:{server.server_address[1]}",
        token_file=ROOT / "tools/fake-k8s.token",
        ca_file=ca,
    )
    yield {"prom": prom, "cred": cred, "tmp": tmp_path}
    server.shutdown()


def _w(prom: ModuleType, ns: str, kind: str, name: str) -> Workload:
    return Workload("k8s-demo", ns, kind, name, "web")  # type: ignore[arg-type]


async def test_rollout_restart_conserta_o_crash(cluster: dict[str, Any]) -> None:
    prom = cluster["prom"]
    prom._k8s[("loja", "checkout")]["fault"] = "crash"
    pods_before = prom._pods("loja", "checkout", prom._k8s[("loja", "checkout")])
    res = await KubeRunner().run(
        _w(prom, "loja", "deployment", "checkout"), cluster["cred"], "rollout-restart", {}, 30
    )
    assert res.status == "ok", res.error
    w = prom._k8s[("loja", "checkout")]
    assert w["fault"] == "ok"
    assert prom._pods("loja", "checkout", w) != pods_before  # ReplicaSet novo


async def test_escalar(cluster: dict[str, Any]) -> None:
    prom = cluster["prom"]
    res = await KubeRunner().run(
        _w(prom, "loja", "deployment", "vitrine"), cluster["cred"], "scale", {"replicas": "5"}, 30
    )
    assert res.status == "ok", res.error
    assert "3 -> 5" in res.stdout
    pods = prom._pods("loja", "vitrine", prom._k8s[("loja", "vitrine")])
    assert len({p for p, _ in pods}) == 5  # nomes distintos


async def test_recriar_pod_confere_dono_e_uid(cluster: dict[str, Any]) -> None:
    prom = cluster["prom"]
    prom._k8s[("loja", "checkout")]["fault"] = "crash"
    pod = prom._pods("loja", "checkout", prom._k8s[("loja", "checkout")])[0][0]
    runner = KubeRunner()
    # pod de outro workload: a API diz outro dono, nada é apagado
    res = await runner.run(
        _w(prom, "loja", "deployment", "vitrine"), cluster["cred"], "delete-pod", {"pod": pod}, 30
    )
    assert res.status == "refused"
    assert prom._k8s[("loja", "checkout")]["fault"] == "crash"
    res = await runner.run(
        _w(prom, "loja", "deployment", "checkout"), cluster["cred"], "delete-pod", {"pod": pod}, 30
    )
    assert res.status == "ok", res.error
    assert prom._k8s[("loja", "checkout")]["fault"] == "ok"
    assert pod not in {
        p for p, _ in prom._pods("loja", "checkout", prom._k8s[("loja", "checkout")])
    }


async def test_token_errado_e_ca_errada(cluster: dict[str, Any]) -> None:
    prom = cluster["prom"]
    tmp: Path = cluster["tmp"]
    bad_token = tmp / "bad.token"
    bad_token.write_text("outro", encoding="utf-8")
    cred = cluster["cred"].model_copy(update={"token_file": bad_token})
    w = _w(prom, "loja", "deployment", "checkout")
    res = await KubeRunner().run(w, cred, "rollout-restart", {}, 30)
    assert res.status == "error" and "token recusado" in (res.error or "")
    # sem a CA do cluster, o certificado não é aceito (TLS verificado de verdade)
    cred = cluster["cred"].model_copy(update={"ca_file": None})
    res = await KubeRunner().run(w, cred, "rollout-restart", {}, 30)
    assert res.status == "error" and "ConnectError" in (res.error or "")
    assert prom._k8s[("loja", "checkout")]["rev"] == 0  # nada mudou


def test_cluster_falso_aguenta_zero_replicas(cluster: dict[str, Any]) -> None:
    prom = cluster["prom"]
    prom._k8s[("loja", "checkout")]["fault"] = "crash"
    assert prom.k8s_scale("loja", "deployment", "checkout", 0) == 2
    rows = dict(
        (labels["deployment"], v)
        for labels, v in prom._k8s_rows("kube_deployment_status_replicas_available")
    )
    assert rows["checkout"] == 0
    assert (
        prom.k8s_replicaset_owner(
            "loja", prom._rs_name("loja", "checkout", prom._k8s[("loja", "checkout")])
        )
        == "checkout"
    )


def test_sem_cryptography_a_api_falsa_so_avisa(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """O job piloto do CI roda o fake_sources.py com Python puro: nada pode cair por isso."""
    _load("fake_prometheus")
    sources = _load("fake_sources")
    monkeypatch.setitem(sys.modules, "cryptography", None)  # import passa a falhar
    assert sources._kube_api("127.0.0.1") is None
    assert "DESLIGADA: falta a biblioteca cryptography" in capsys.readouterr().out
