"""Etapa 3: runbooks com alvos permitidos, alertas e verificação pós-execução."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from obsmap.actions import Action, Catalog, load_catalog
from obsmap.audit import AuditLog, verify
from obsmap.config import Limits, Thresholds
from obsmap.credentials import Credentials
from obsmap.datasources.base import NodeMetrics, Snapshot
from obsmap.db import Database
from obsmap.executor.base import TargetResult
from obsmap.executor.manager import ExecError, ExecutionManager
from obsmap.health import HealthService
from obsmap.inventory import Inventory, Node
from obsmap.security.users import Role, UserStore
from obsmap.telemetry import Telemetry

SENHA = "senha-bem-comprida-1"
ROOT = Path(__file__).parent.parent

INVENTORY = Inventory.model_validate(
    {
        "groups": {"web": {}, "db": {}},
        "nodes": [
            {"name": "web-01", "group": "web", "os": "linux", "address": "h1", "credential": "k"},
            {"name": "web-02", "group": "web", "os": "linux", "address": "h2", "credential": "k"},
            {"name": "db-01", "group": "db", "os": "linux", "address": "h3", "credential": "k"},
        ],
    }
)
CATALOG = Catalog.model_validate(
    {
        "actions": [
            {
                "id": "fix",
                "title": "Reiniciar coletor",
                "os": "linux",
                "command": "restart-it",
                "risk": "medium",
                "targets": {"groups": ["web"]},
                "alerts": ["InstanceDown"],
                "verify": {"expect": "ok", "timeout_s": 5},
            },
            {"id": "plain", "title": "p", "os": "linux", "command": "uptime"},
            {
                "id": "only-db",
                "title": "d",
                "os": "linux",
                "command": "x",
                "targets": {"nodes": ["db-01"]},
            },
        ]
    }
)
CREDS = Credentials.model_validate(
    {"credentials": {"k": {"type": "ssh_key", "username": "u", "key_file": "/nao/existe"}}}
)


class Runner:
    def __init__(self) -> None:
        self.status = "ok"

    async def run(
        self, node: Node, credential: Any, command: str, timeout_s: int, max_output: int
    ) -> TargetResult:
        return TargetResult(node.name, self.status, exit_code=0 if self.status == "ok" else 1)  # type: ignore[arg-type]


@pytest.fixture
def env(tmp_path: Path, db: Database) -> dict[str, Any]:
    users = UserStore(db)
    audit = AuditLog(tmp_path / "audit.log", db)
    runner = Runner()
    mgr = ExecutionManager(db, audit, users, INVENTORY, CATALOG, CREDS, Limits(), {"linux": runner})
    return {
        "mgr": mgr,
        "runner": runner,
        "audit": audit,
        "db": db,
        "op": users.create("op", SENHA, Role.OPERATOR, ["*"], ["*"]),
    }


# --- modelo ---------------------------------------------------------------------------


def test_targets_restringe_onde_o_runbook_roda() -> None:
    fix = CATALOG.get("fix")
    only_db = CATALOG.get("only-db")
    assert fix is not None and only_db is not None
    web, db = INVENTORY.get("web-01"), INVENTORY.get("db-01")
    assert web is not None and db is not None
    assert fix.allows(web) and not fix.allows(db)
    assert only_db.allows(db) and not only_db.allows(web)
    assert CATALOG.get("plain").allows(db)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "extra",
    [
        {"targets": {}},  # targets vazio não significa "todos"
        {"verify": {"expect": "verde"}},
        {"verify": {"timeout_s": 1}},  # prazo mínimo de 5 s
        {"verify": {"timeout_s": 10_000}},
        {"alerts": [""]},
    ],
)
def test_runbook_invalido(extra: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Action.model_validate({"id": "x", "title": "x", "os": "linux", "command": "y", **extra})


def test_visao_publica_do_runbook() -> None:
    view = CATALOG.get("fix").public_view()  # type: ignore[union-attr]
    assert view["alerts"] == ["InstanceDown"]
    assert view["targets"] == {"groups": ["web"], "nodes": []}
    assert view["verify"] == {"expect": "ok", "timeout_s": 5}
    assert "command" not in view  # o comando não vai ao navegador


def test_runbooks_da_demo_e_do_exemplo_carregam() -> None:
    demo = load_catalog(ROOT / "deploy/demo/actions.yaml")
    restart = demo.get("exporter-restart")
    assert restart is not None and "InstanceDown" in restart.alerts and restart.verify
    example = load_catalog(ROOT / "examples/actions.yaml")
    assert example.get("service-restart").verify is not None  # type: ignore[union-attr]


# --- execução com verificação ---------------------------------------------------------------


def test_alvo_fora_dos_targets_recusado_no_servidor(env: dict[str, Any]) -> None:
    with pytest.raises(ExecError) as exc:
        env["mgr"].submit(env["op"], "fix", ["db-01"], {})
    assert exc.value.status == 403 and "não é permitida" in exc.value.message


async def test_verificacao_passa_quando_no_volta_a_verde(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    calls: list[tuple[list[str], frozenset[str], float]] = []

    async def verifier(
        names: list[str], accept: frozenset[str], limit_s: float
    ) -> tuple[bool, dict[str, str]]:
        calls.append((names, accept, limit_s))
        return True, dict.fromkeys(names, "ok")

    mgr.verifier = verifier
    run = mgr.submit(env["op"], "fix", ["web-02"], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "succeeded"
    assert run["verification"]["result"] == "passed"
    assert run["verification"]["nodes"] == {"web-02": "ok"}
    assert calls == [(["web-02"], frozenset({"ok"}), 5)]
    texto = env["audit"].path.read_text()
    assert "run.verified" in texto
    assert verify(env["audit"].path, env["db"]).ok


async def test_verificacao_falha_quando_no_segue_vermelho(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]

    async def verifier(
        names: list[str], accept: frozenset[str], limit_s: float
    ) -> tuple[bool, dict[str, str]]:
        return False, dict.fromkeys(names, "down")

    mgr.verifier = verifier
    run = mgr.submit(env["op"], "fix", ["web-02"], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    # o comando rodou (succeeded), mas o problema não foi resolvido: a verificação diz isso
    assert run["status"] == "succeeded"
    assert run["verification"]["result"] == "failed"
    assert run["verification"]["nodes"] == {"web-02": "down"}


async def test_sem_fonte_de_dados_verificacao_indisponivel(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "fix", ["web-01"], {})
    await mgr.wait(run["id"])
    assert mgr.get(env["op"], run["id"])["verification"]["result"] == "unavailable"


async def test_comando_falhou_nao_verifica(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    env["runner"].status = "failed"
    called = False

    async def verifier(
        names: list[str], accept: frozenset[str], limit_s: float
    ) -> tuple[bool, dict[str, str]]:
        nonlocal called
        called = True
        return True, {}

    mgr.verifier = verifier
    run = mgr.submit(env["op"], "fix", ["web-01"], {})
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "failed" and run["verification"] is None and not called


async def test_runbook_sem_verify_nao_verifica(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    run = mgr.submit(env["op"], "plain", ["web-01"], {})
    await mgr.wait(run["id"])
    assert mgr.get(env["op"], run["id"])["verification"] is None


async def test_cancelar_durante_verificacao(env: dict[str, Any]) -> None:
    mgr: ExecutionManager = env["mgr"]
    started = asyncio.Event()

    async def verifier(
        names: list[str], accept: frozenset[str], limit_s: float
    ) -> tuple[bool, dict[str, str]]:
        started.set()
        await asyncio.sleep(60)
        return True, {}

    mgr.verifier = verifier
    run = mgr.submit(env["op"], "fix", ["web-01"], {})
    await asyncio.wait_for(started.wait(), 5)
    assert mgr.get(env["op"], run["id"])["status"] == "verifying"
    mgr.cancel(env["op"], run["id"])
    await mgr.wait(run["id"])
    run = mgr.get(env["op"], run["id"])
    assert run["status"] == "succeeded" and run["verification"]["result"] == "cancelled"


def test_verificacao_interrompida_no_boot(env: dict[str, Any]) -> None:
    db: Database = env["db"]
    db.execute(
        "INSERT INTO runs (id, requester_id, action_id, params_json, targets_json, status, "
        "created_at) VALUES ('r1', ?, 'fix', '{}', '[\"web-01\"]', 'verifying', 1)",
        (env["op"].id,),
    )
    assert env["mgr"].mark_interrupted() == 1
    run = env["mgr"].get(env["op"], "r1")
    assert run["status"] == "succeeded" and run["verification"] == {"result": "interrupted"}


# --- HealthService.wait_for -------------------------------------------------------------


class FlakyDS:
    """web-01 fora do ar nas primeiras `down_for` consultas, depois volta."""

    name = "fake"

    def __init__(self, down_for: int) -> None:
        self.down_for = down_for
        self.calls = 0

    async def fetch(self, nodes: list[Node]) -> Snapshot:
        self.calls += 1
        up = self.calls > self.down_for
        return Snapshot({n.name: NodeMetrics(up=up if n.name == "web-01" else True) for n in nodes})

    async def aclose(self) -> None:
        pass


async def test_wait_for_reconsulta_ate_voltar(monkeypatch: pytest.MonkeyPatch) -> None:
    ds = FlakyDS(down_for=2)
    svc = HealthService(ds, INVENTORY, Thresholds(), 1, Telemetry())
    sleeps: list[float] = []

    async def fake_sleep(s: float) -> None:
        sleeps.append(s)

    monkeypatch.setattr("obsmap.health.asyncio.sleep", fake_sleep)
    outcome = await svc.wait_for(["web-01"], frozenset({"ok"}), timeout_s=30)
    assert outcome == (True, {"web-01": "ok"})
    assert ds.calls == 3  # uma consulta nova por tentativa, não o cache
    assert len(sleeps) == 2


async def test_wait_for_estoura_prazo() -> None:
    ds = FlakyDS(down_for=10_000)
    svc = HealthService(ds, INVENTORY, Thresholds(), 1, Telemetry())
    outcome = await svc.wait_for(["web-01", "web-02"], frozenset({"ok"}), timeout_s=0)
    assert outcome == (False, {"web-01": "down", "web-02": "ok"})


async def test_wait_for_aceita_up() -> None:
    ds = FlakyDS(down_for=0)
    svc = HealthService(ds, INVENTORY, Thresholds(cpu=1), 1, Telemetry())
    ds_metrics = await ds.fetch(INVENTORY.nodes)
    assert ds_metrics.metrics["web-01"].up
    outcome = await svc.wait_for(["web-01"], frozenset({"ok", "warning", "critical"}), 0)
    assert outcome is not None and outcome[0]


async def test_wait_for_sem_fonte() -> None:
    svc = HealthService(None, INVENTORY, Thresholds(), 1, Telemetry())
    assert await svc.wait_for(["web-01"], frozenset({"ok"}), 5) is None


# --- migração do banco ----------------------------------------------------------------------


def test_banco_antigo_ganha_coluna_de_verificacao(tmp_path: Path) -> None:
    path = tmp_path / "antigo.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE runs (id TEXT PRIMARY KEY, requester_id INTEGER NOT NULL, "
        "action_id TEXT NOT NULL, params_json TEXT NOT NULL, targets_json TEXT NOT NULL, "
        "status TEXT NOT NULL, approver_id INTEGER, created_at REAL NOT NULL, "
        "finished_at REAL, results_json TEXT)"
    )
    conn.execute(
        "INSERT INTO runs VALUES ('a', 1, 'x', '{}', '[]', 'succeeded', NULL, 1, 2, ?)",
        (json.dumps([]),),
    )
    conn.commit()
    conn.close()
    db = Database(path)
    cols = {r[1] for r in db.query("PRAGMA table_info(runs)")}
    row = db.one("SELECT verify_json, status FROM runs WHERE id = 'a'")
    db.close()
    assert "verify_json" in cols
    assert row is not None and row["status"] == "succeeded" and row["verify_json"] is None
