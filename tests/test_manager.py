from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from obsmap.actions import Catalog
from obsmap.audit import AuditLog, verify
from obsmap.config import Limits
from obsmap.credentials import Credentials
from obsmap.db import Database
from obsmap.executor.base import TargetResult
from obsmap.executor.live import emit
from obsmap.executor.manager import ExecError, ExecutionManager
from obsmap.inventory import Inventory, Node
from obsmap.security.users import Role, UserStore

SENHA = "senha-bem-comprida-1"

INVENTORY = Inventory.model_validate(
    {
        "groups": {"web": {}, "db": {}},
        "nodes": [
            {"name": "web-01", "group": "web", "os": "linux", "address": "h1", "credential": "k"},
            {"name": "web-02", "group": "web", "os": "linux", "address": "h2", "credential": "k"},
            {"name": "db-01", "group": "db", "os": "linux", "address": "h3", "credential": "k"},
            {"name": "win-01", "group": "web", "os": "windows", "address": "h4", "credential": "k"},
            {"name": "sem-cred", "group": "web", "os": "linux", "address": "h5", "credential": "x"},
        ],
    }
)
CATALOG = Catalog.model_validate(
    {
        "actions": [
            {"id": "uptime", "title": "u", "os": "linux", "command": "uptime"},
            {
                "id": "restart",
                "title": "r",
                "os": "linux",
                "command": "systemctl restart {svc}",
                "risk": "high",
                "params": {"svc": {"type": "enum", "choices": ["nginx"]}},
            },
            {
                "id": "echo",
                "title": "e",
                "os": "linux",
                "command": "echo {msg}",
                "params": {"msg": {"type": "string", "pattern": "^.*$"}},
            },
        ]
    }
)
CREDS = Credentials.model_validate(
    {"credentials": {"k": {"type": "ssh_key", "username": "u", "key_file": "/nao/existe"}}}
)


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.block = asyncio.Event()
        self.blocking = False

    async def run(
        self, node: Node, credential: Any, command: str, timeout_s: int, max_output: int
    ) -> TargetResult:
        self.calls.append((node.name, command))
        emit("stdout", f"parcial de {node.name}\n".encode())  # como o SSH faz a cada pedaço
        if self.blocking:
            await self.block.wait()
        return TargetResult(node.name, "ok", exit_code=0, stdout="saida secreta")


@pytest.fixture
def env(tmp_path: Path, db: Database) -> dict[str, Any]:
    users = UserStore(db)
    audit = AuditLog(tmp_path / "audit.log", db)
    runner = FakeRunner()
    mgr = ExecutionManager(
        db,
        audit,
        users,
        INVENTORY,
        CATALOG,
        CREDS,
        Limits(max_targets_per_run=3, per_user_concurrency=1),
        {"linux": runner},
    )
    return {
        "mgr": mgr,
        "runner": runner,
        "audit": audit,
        "db": db,
        "op": users.create("op", SENHA, Role.OPERATOR, ["web"], ["uptime", "restart", "echo"]),
        "op2": users.create("op2", SENHA, Role.OPERATOR, ["web"], ["restart"]),
        "op_db": users.create("opdb", SENHA, Role.OPERATOR, ["db"], ["*"]),
        "leitor": users.create("leitor", SENHA, Role.READER, ["*"], ["*"]),
        "admin": users.create("adm", SENHA, Role.ADMIN, ["*"], ["*"]),
    }


async def test_execucao_simples_e_auditoria(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "uptime", ["web-01", "web-02"], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "succeeded"
    assert sorted(r["node"] for r in run["results"]) == ["web-01", "web-02"]
    texto = env["audit"].path.read_text()
    assert "run.requested" in texto and "run.finished" in texto
    assert "saida secreta" not in texto  # saída nunca vai para a auditoria
    assert verify(env["audit"].path, env["db"]).ok


@pytest.mark.parametrize(
    ("user", "action", "targets", "params", "status"),
    [
        ("op", "nao-existe", ["web-01"], {}, 404),
        ("op", "uptime", [], {}, 400),
        ("op", "uptime", ["web-01", "web-01"], {}, 400),
        ("op", "uptime", ["web-01", "web-02", "db-01", "win-01"], {}, 400),  # > max alvos
        ("op", "uptime", ["192.0.2.11"], {}, 404),  # IP: fora do inventário
        ("op", "uptime", ["db-01"], {}, 403),  # grupo sem permissão
        ("op2", "uptime", ["web-01"], {}, 403),  # ação sem permissão
        ("leitor", "uptime", ["web-01"], {}, 403),  # papel leitor
        ("op", "uptime", ["win-01"], {}, 400),  # SO errado
        ("op", "restart", ["web-01"], {"svc": "sshd"}, 400),  # parâmetro fora do enum
        ("op", "uptime", ["web-01"], {"extra": "x"}, 400),
    ],
)
def test_validacao_no_servidor(
    env: dict[str, Any],
    user: str,
    action: str,
    targets: list[str],
    params: dict[str, Any],
    status: int,
) -> None:
    with pytest.raises(ExecError) as exc:
        env["mgr"].submit(env[user], action, targets, params)
    assert exc.value.status == status
    assert env["runner"].calls == []


async def test_alto_risco_exige_segunda_pessoa(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "restart", ["web-01"], {"svc": "nginx"})
    assert run["status"] == "pending_approval"
    assert env["runner"].calls == []

    with pytest.raises(ExecError) as exc:
        mgr.approve(env["op"], run["id"])  # autoaprovação
    assert exc.value.status == 403
    with pytest.raises(ExecError):
        mgr.approve(env["op_db"], run["id"])  # aprovador sem permissão no grupo web
    with pytest.raises(ExecError):
        mgr.approve(env["leitor"], run["id"])

    run = mgr.approve(env["op2"], run["id"])
    assert run["approver"] == "op2"
    await mgr.wait(run["id"])
    assert mgr.get(env["op"], run["id"])["status"] == "succeeded"
    assert env["runner"].calls == [("web-01", "systemctl restart nginx")]
    with pytest.raises(ExecError) as exc:
        mgr.approve(env["admin"], run["id"])  # não aprova duas vezes
    assert exc.value.status == 409


def test_rejeicao_e_cancelamento_de_pendente(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    r1 = mgr.submit(env["op"], "restart", ["web-01"], {"svc": "nginx"})
    assert mgr.reject(env["op2"], r1["id"])["status"] == "rejected"
    r2 = mgr.submit(env["op"], "restart", ["web-01"], {"svc": "nginx"})
    assert mgr.cancel(env["op"], r2["id"])["status"] == "cancelled"
    assert env["runner"].calls == []


async def test_limite_por_usuario_e_cancelamento(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    env["runner"].blocking = True
    run = mgr.submit(env["op"], "uptime", ["web-01"], {})
    await asyncio.sleep(0)
    with pytest.raises(ExecError) as exc:
        mgr.submit(env["op"], "uptime", ["web-02"], {})
    assert exc.value.status == 429
    with pytest.raises(ExecError):
        mgr.cancel(env["op2"], run["id"])  # outro operador não cancela
    mgr.cancel(env["op"], run["id"])
    await mgr.wait(run["id"])
    assert mgr.get(env["op"], run["id"])["status"] == "cancelled"
    # liberou a vaga
    run2 = mgr.submit(env["op"], "uptime", ["web-02"], {})
    env["runner"].block.set()
    await mgr.wait(run2["id"])


async def test_credencial_ausente_vira_erro(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["admin"], "uptime", ["sem-cred"], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["admin"], run["id"])
    assert run["status"] == "failed"
    assert run["results"][0]["error"] == "credencial não configurada"


async def test_segredo_em_parametro_mascarado_na_auditoria(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "echo", ["web-01"], {"msg": "--password hunter2"})
    await mgr.wait(run["id"])
    assert "hunter2" not in env["audit"].path.read_text()


async def test_visibilidade(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "uptime", ["web-01"], {})
    await mgr.wait(run["id"])
    assert mgr.get(env["admin"], run["id"])
    with pytest.raises(ExecError) as exc:
        mgr.get(env["op_db"], run["id"])
    assert exc.value.status == 404
    assert [r["id"] for r in mgr.list(env["op"])] == [run["id"]]
    assert mgr.list(env["op_db"]) == []


async def test_leitor_acompanha_sem_ver_a_saida(env: dict[str, Any]) -> None:
    """Opção "c": leitor do grupo vê comando, status e quem rodou; a saída, não."""
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "uptime", ["web-01"], {})
    await mgr.wait(run["id"])

    full = mgr.get(env["op"], run["id"])
    assert full["output_visible"] is True and full["command"] == "uptime"
    assert full["results"][0]["stdout"] == "saida secreta"

    summary = mgr.get(env["leitor"], run["id"])
    assert summary["output_visible"] is False
    assert summary["command"] == "uptime" and summary["requester"] == "op"
    assert summary["results"] == [
        {"node": "web-01", "status": "ok", "exit_code": 0, "duration_ms": 0}
    ]
    assert "saida secreta" not in json.dumps(mgr.list(env["leitor"]))

    # operador do grupo sem permissão nesse runbook também só acompanha
    assert mgr.get(env["op2"], run["id"])["output_visible"] is False


async def test_leitor_de_outro_grupo_nao_ve(env: dict[str, Any], db: Database) -> None:
    mgr: ExecutionManager = env["mgr"]
    leitor_db = UserStore(db).create("leitordb", SENHA, Role.READER, ["db"], [])
    run = mgr.submit(env["op"], "uptime", ["web-01"], {})
    await mgr.wait(run["id"])
    with pytest.raises(ExecError) as exc:
        mgr.get(leitor_db, run["id"])
    assert exc.value.status == 404
    assert mgr.list(leitor_db) == []


async def test_comando_guardado_mascarado(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "echo", ["web-01"], {"msg": "token=abc123secreto"})
    await mgr.wait(run["id"])
    assert env["runner"].calls[-1][1] == "echo token=abc123secreto"  # roda o comando real
    view = mgr.get(env["admin"], run["id"])
    assert "abc123secreto" not in view["command"] and view["command"].startswith("echo token=")
    assert "abc123secreto" not in json.dumps(view["params"])


def test_previa_valida_igual_ao_submit_e_nao_roda(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    p = mgr.preview(env["op"], "restart", ["web-01"], {"svc": "nginx"})
    assert p["command"] == "systemctl restart nginx"
    assert p["risk"] == "high" and p["targets"] == ["web-01"]
    assert env["runner"].calls == [] and mgr.list(env["admin"]) == []  # nada criado
    for user, action, targets, params, status in [
        ("op", "restart", ["web-01"], {"svc": "apache"}, 400),  # fora do enum
        ("op", "uptime", ["db-01"], {}, 403),  # grupo sem permissão
        ("op", "uptime", ["10.0.0.1"], {}, 404),  # fora do inventário
        ("leitor", "uptime", ["web-01"], {}, 403),
    ]:
        with pytest.raises(ExecError) as exc:
            mgr.preview(env[user], action, targets, params)
        assert exc.value.status == status


def test_interrompidas_no_boot(env: dict[str, Any]) -> None:
    db: Database = env["db"]
    db.execute(
        "INSERT INTO runs (id, requester_id, action_id, params_json, targets_json, status, "
        "created_at) VALUES ('x', ?, 'uptime', '{}', ?, 'running', 0)",
        (env["op"].id, json.dumps(["web-01"])),
    )
    assert env["mgr"].mark_interrupted() == 1
    assert env["mgr"].get(env["op"], "x")["status"] == "interrupted"


async def test_saida_ao_vivo_enquanto_roda(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    runner: FakeRunner = env["runner"]
    runner.blocking = True
    run = mgr.submit(env["op"], "uptime", ["web-01", "web-02"], {})
    live = mgr.live.get(run["id"])
    assert live is not None
    for _ in range(50):
        if len(live.data) == 2:
            break
        await asyncio.sleep(0.01)
    assert bytes(live.data[("web-01", "stdout")]) == b"parcial de web-01\n"
    assert bytes(live.data[("web-02", "stdout")]) == b"parcial de web-02\n"
    runner.block.set()
    await mgr.wait(run["id"])
    assert live.done and mgr.live.get(run["id"]) is None  # terminou: buffer descartado
    assert mgr.get(env["op"], run["id"])["status"] == "succeeded"
