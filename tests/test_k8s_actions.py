from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import ValidationError

from obsmap.actions import Action, Catalog
from obsmap.audit import AuditLog, verify
from obsmap.config import Limits
from obsmap.credentials import Credentials
from obsmap.db import Database
from obsmap.executor.kube import KubeRunner
from obsmap.executor.manager import ExecError, ExecutionManager, parse_workload_id
from obsmap.inventory import Inventory
from obsmap.kubernetes import Container, Pod, Workload
from obsmap.security.users import Role, UserStore
from test_kube_api import FakeApi

SENHA = "senha-bem-comprida-1"
RESTART = "k8s-demo/loja/deployment/checkout"
REDIS = "k8s-demo/loja/statefulset/redis"
FLUENT = "k8s-demo/loja/daemonset/fluent-bit"
PAG = "k8s-demo/pagamentos/deployment/api"
POD = "checkout-7d9f-abcde"

INVENTORY = Inventory.model_validate(
    {
        "groups": {"web": {}, "app": {}},
        "nodes": [{"name": "web-01", "group": "web", "os": "linux", "address": "h1"}],
        "clusters": [
            {
                "name": "k8s-demo",
                "namespaces": {"loja": "web", "pagamentos": "app"},
                "credential": "k8s",
            },
            {"name": "so-leitura", "namespaces": {"loja": "web"}},
        ],
    }
)
CATALOG = Catalog.model_validate(
    {
        "actions": [
            {"id": "uptime", "title": "u", "os": "linux", "command": "uptime"},
            {
                "id": "k8s-restart",
                "title": "r",
                "os": "kubernetes",
                "operation": "rollout-restart",
                "verify": {"expect": "ok", "timeout_s": 30},
            },
            {
                "id": "k8s-scale",
                "title": "s",
                "os": "kubernetes",
                "operation": "scale",
                "params": {"replicas": {"type": "int", "min": 1, "max": 10}},
            },
            {
                "id": "k8s-recriar-pod",
                "title": "p",
                "os": "kubernetes",
                "operation": "delete-pod",
                "risk": "high",
                "targets": {"groups": ["web"]},
            },
        ]
    }
)


def _workload(wid: str, pods: tuple[str, ...] = ()) -> Workload:
    cluster, ns, kind, name = wid.split("/")
    return Workload(
        cluster=cluster,
        namespace=ns,
        kind=kind,  # type: ignore[arg-type]
        name=name,
        group=INVENTORY.clusters[0].namespaces[ns],
        desired=2,
        available=1,
        pods=tuple(Pod(p, "Running", None, (Container("app"),)) for p in pods),
        pod_count=len(pods),
    )


WORKLOADS = {
    RESTART: _workload(RESTART, (POD,)),
    REDIS: _workload(REDIS),
    FLUENT: _workload(FLUENT),
    PAG: _workload(PAG),
}


def _objects(owner: str = "checkout") -> dict[str, Any]:
    return {
        f"/api/v1/namespaces/loja/pods/{POD}": {
            "metadata": {
                "name": POD,
                "uid": "uid-1",
                "ownerReferences": [
                    {"kind": "ReplicaSet", "name": "checkout-7d9f", "controller": True}
                ],
            }
        },
        "/apis/apps/v1/namespaces/loja/replicasets/checkout-7d9f": {
            "metadata": {
                "ownerReferences": [{"kind": "Deployment", "name": owner, "controller": True}]
            }
        },
        "/apis/apps/v1/namespaces/loja/deployments/checkout/scale": {"spec": {"replicas": 3}},
    }


@pytest.fixture
def env(tmp_path: Path, db: Database) -> dict[str, Any]:
    token = tmp_path / "token"
    token.write_text("token-de-teste", encoding="utf-8")
    creds = Credentials.model_validate(
        {
            "credentials": {
                "k8s": {
                    "type": "kubernetes",
                    "server": "https://k8s.exemplo.interno:6443",
                    "token_file": str(token),
                }
            }
        }
    )
    users = UserStore(db)
    audit = AuditLog(tmp_path / "audit.log", db)
    api = FakeApi(_objects())
    mgr = ExecutionManager(
        db,
        audit,
        users,
        INVENTORY,
        CATALOG,
        creds,
        Limits(max_targets_per_run=3),
        {},
        kube_runner=KubeRunner(transport=httpx.MockTransport(api.handler)),
    )
    mgr.workloads = WORKLOADS.get
    return {
        "mgr": mgr,
        "api": api,
        "audit": audit,
        "op": users.create("op", SENHA, Role.OPERATOR, ["web"], ["*"]),
        "op2": users.create("op2", SENHA, Role.OPERATOR, ["web"], ["*"]),
        "op_app": users.create("opapp", SENHA, Role.OPERATOR, ["app"], ["k8s-restart"]),
        "leitor": users.create("leitor", SENHA, Role.READER, ["web"], []),
    }


# --- catálogo ---------------------------------------------------------------------------


def _action(**kw: Any) -> Action:
    return Action.model_validate({"id": "a", "title": "a", "os": "kubernetes", **kw})


@pytest.mark.parametrize(
    "kw",
    [
        {},  # sem operation
        {"operation": "rollout-restart", "command": "kubectl x"},
        {"operation": "scale"},  # sem replicas
        {"operation": "scale", "params": {"replicas": {"type": "int", "min": 1}}},  # sem max
        {"operation": "scale", "params": {"replicas": {"type": "int", "min": 0, "max": 5000}}},
        {"operation": "delete-pod", "params": {"x": {"type": "int"}}},
        {"operation": "rollout-restart", "targets": {"nodes": ["web-01"]}},
        {"operation": "apagar-tudo"},
    ],
)
def test_runbook_kubernetes_invalido(kw: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _action(**kw)


def test_runbook_de_shell_continua_exigindo_comando() -> None:
    with pytest.raises(ValidationError):
        Action.model_validate({"id": "a", "title": "a", "os": "linux"})
    with pytest.raises(ValidationError):
        Action.model_validate(
            {"id": "a", "title": "a", "os": "linux", "command": "x", "operation": "scale"}
        )


def test_tipos_de_workload_por_operacao() -> None:
    restart, scale, pod = (CATALOG.get(i) for i in ("k8s-restart", "k8s-scale", "k8s-recriar-pod"))
    assert restart and scale and pod
    assert restart.allows_workload("daemonset", "web")
    assert not scale.allows_workload("daemonset", "web")
    assert pod.allows_workload("deployment", "web") and not pod.allows_workload("deployment", "app")
    assert set(pod.params) == {"pod"}
    assert pod.public_view()["operation"] == "delete-pod"
    assert not restart.allows(INVENTORY.nodes[0])  # runbook de cluster nunca vale para nó


def test_id_de_workload() -> None:
    assert parse_workload_id(RESTART) == ("k8s-demo", "loja", "deployment", "checkout")
    for bad in ("web-01", "a/b/c", "a/b/job/c", "a/../deployment/c", "a/B/deployment/c"):
        assert parse_workload_id(bad) is None


# --- execução ---------------------------------------------------------------------------


async def test_rollout_restart_com_auditoria_e_verificacao(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    checked: list[list[str]] = []

    async def verifier(
        names: list[str], accept: frozenset[str], _limit: float
    ) -> tuple[bool, dict[str, str]]:
        checked.append(names)
        return True, dict.fromkeys(names, "ok")

    mgr.verifier = verifier
    preview = mgr.preview(env["op"], "k8s-restart", [RESTART], {})
    assert preview["command"] == (
        "kubectl -n loja rollout restart deployment/checkout  # cluster k8s-demo"
    )
    run = mgr.submit(env["op"], "k8s-restart", [RESTART], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "succeeded"
    assert run["verification"]["result"] == "passed"
    assert checked == [[RESTART]]
    (res,) = run["results"]
    assert res["node"] == RESTART and res["status"] == "ok"
    assert "reiniciado" in res["stdout"]
    (req,) = env["api"].requests
    assert req.method == "PATCH" and req.url.path.endswith("/deployments/checkout")
    assert verify(env["audit"].path).ok
    text = env["audit"].path.read_text(encoding="utf-8")
    assert "rollout restart deployment/checkout" in text
    assert "token-de-teste" not in text


async def test_escalar_valida_replicas_e_tipo(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    with pytest.raises(ExecError) as exc:
        mgr.submit(env["op"], "k8s-scale", [RESTART], {"replicas": 50})
    assert exc.value.status == 400
    with pytest.raises(ExecError) as exc:
        mgr.submit(env["op"], "k8s-scale", [FLUENT], {"replicas": 2})
    assert exc.value.status == 403  # DaemonSet não escala
    run = mgr.submit(env["op"], "k8s-scale", [RESTART], {"replicas": 5})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "succeeded"
    assert "3 -> 5" in run["results"][0]["stdout"]
    assert run["command"].startswith("kubectl -n loja scale deployment/checkout --replicas=5")


async def test_recriar_pod_exige_aprovacao_e_confere_dono_na_api(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "k8s-recriar-pod", [RESTART], {"pod": POD})
    assert run["status"] == "pending_approval"
    with pytest.raises(ExecError):
        mgr.approve(env["op"], run["id"])  # quem pediu não aprova
    mgr.approve(env["op2"], run["id"])
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "succeeded", run["results"]
    delete = env["api"].requests[-1]
    assert delete.method == "DELETE" and delete.url.path.endswith(f"/pods/{POD}")
    assert json.loads(delete.content)["preconditions"] == {"uid": "uid-1"}


async def test_recriar_pod_recusa_se_a_api_diz_outro_dono(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    env["api"].objects = _objects(owner="outro-deployment")
    run = mgr.submit(env["op"], "k8s-recriar-pod", [RESTART], {"pod": POD})
    mgr.approve(env["op2"], run["id"])
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "failed"
    assert run["results"][0]["status"] == "refused"
    assert all(r.method == "GET" for r in env["api"].requests)  # nada foi apagado


def test_recriar_pod_so_de_pod_do_workload(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    with pytest.raises(ExecError) as exc:
        mgr.submit(env["op"], "k8s-recriar-pod", [RESTART], {"pod": "outro-pod"})
    assert exc.value.status == 404
    with pytest.raises(ExecError) as exc:
        mgr.submit(env["op"], "k8s-recriar-pod", [RESTART, REDIS], {"pod": POD})
    assert exc.value.status == 400


@pytest.mark.parametrize(
    "user, action, target, status",
    [
        ("op", "k8s-restart", "k8s-demo/kube-system/deployment/coredns", 404),
        ("op", "k8s-restart", "outro/loja/deployment/checkout", 404),
        ("op", "k8s-restart", "so-leitura/loja/deployment/checkout", 400),
        ("op", "k8s-restart", "k8s-demo/loja/deployment/nao-existe", 404),
        ("op", "k8s-restart", "k8s-demo/loja/job/backup", 400),
        ("op", "k8s-restart", "10.0.0.1", 400),
        ("op", "k8s-restart", PAG, 403),  # grupo app: op só tem web
        ("op_app", "k8s-scale", PAG, 403),  # op_app só tem k8s-restart
        ("op", "k8s-recriar-pod", "k8s-demo/pagamentos/deployment/api", 403),  # targets: web
        ("op", "uptime", RESTART, 404),  # runbook de shell não aceita workload
        ("leitor", "k8s-restart", RESTART, 403),
    ],
)
def test_validacao_de_alvo_no_servidor(
    env: dict[str, Any], user: str, action: str, target: str, status: int
) -> None:
    params = {"pod": POD} if action == "k8s-recriar-pod" else {}
    with pytest.raises(ExecError) as exc:
        env["mgr"].submit(env[user], action, [target], params)
    assert exc.value.status == status
    assert env["api"].requests == []


async def test_operador_de_outro_grupo_age_no_seu(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op_app"], "k8s-restart", [PAG], {})
    await mgr.wait(run["id"])
    assert mgr.get(env["op_app"], run["id"])["status"] == "succeeded"
    with pytest.raises(ExecError):
        mgr.get(env["leitor"], run["id"])  # leitor de web não vê o que foi feito em app


async def test_leitor_do_grupo_acompanha_sem_saida(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "k8s-restart", [RESTART], {})
    await mgr.wait(run["id"])
    seen = mgr.get(env["leitor"], run["id"])
    assert seen["output_visible"] is False and "stdout" not in seen["results"][0]


async def test_erro_da_api_vira_falha_legivel(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    env["api"].status = 403
    run = mgr.submit(env["op"], "k8s-restart", [RESTART], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "failed"
    assert "RBAC" in run["results"][0]["error"]


def test_modo_so_leitura_bloqueia(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    mgr.read_only = True
    with pytest.raises(ExecError) as exc:
        mgr.submit(env["op"], "k8s-restart", [RESTART], {})
    assert exc.value.status == 403
