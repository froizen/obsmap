"""Orquestra execuções: validação no servidor, RBAC, aprovação, limites, cancelamento, auditoria."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from obsmap.actions import Action, Catalog, ParamError
from obsmap.audit import AuditLog, mask_data, mask_secrets
from obsmap.config import Limits
from obsmap.credentials import Credentials, KubernetesCredential
from obsmap.db import Database
from obsmap.executor.base import Runner, TargetResult
from obsmap.executor.kube import KubeRunner
from obsmap.executor.live import LiveOutput, current_sink
from obsmap.inventory import Inventory, Node
from obsmap.kubernetes import Workload
from obsmap.security.users import Role, User, UserStore
from obsmap.telemetry import Telemetry

log = logging.getLogger("obsmap.runs")

# (nós, estados aceitos, prazo) -> (passou, status por nó), ou None sem fonte de dados.
Verifier = Callable[
    [list[str], frozenset[str], float], Awaitable[tuple[bool, dict[str, str]] | None]
]


# Workload atual pelo id (cluster/namespace/tipo/nome), do retrato do cluster; None se não há.
WorkloadLookup = Callable[[str], Workload | None]
# Partes do id de workload: regra DNS do Kubernetes (namespace e nomes) e tipo conhecido.
_K8S_PART = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
_K8S_KINDS = frozenset({"deployment", "statefulset", "daemonset"})

READ_ONLY_MSG = "painel em modo só leitura: execução desligada (OBSMAP_READ_ONLY)"


class ExecError(Exception):
    """Erro de regra de negócio, com status HTTP sugerido."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Prepared:
    action: Action
    nodes: list[Node]
    command: str
    timeout_s: int
    workloads: list[Workload] = field(default_factory=list)  # runbook de Kubernetes
    values: dict[str, str] = field(default_factory=dict)

    @property
    def targets(self) -> list[str]:
        return [n.name for n in self.nodes] + [w.id for w in self.workloads]


def parse_workload_id(target: str) -> tuple[str, str, str, str] | None:
    """(cluster, namespace, tipo, nome) de um id de workload, ou None se não for um."""
    parts = target.split("/")
    if len(parts) != 4 or not all(_K8S_PART.fullmatch(p) for p in parts):
        return None
    if parts[2] not in _K8S_KINDS:
        return None
    return parts[0], parts[1], parts[2], parts[3]


def kubectl_equivalent(action: Action, w: Workload, values: dict[str, str]) -> str:
    """O que o runbook faz, escrito como kubectl (só para mostrar e auditar; nada roda assim)."""
    ns, ref = w.namespace, f"{w.kind}/{w.name}"
    if action.operation == "scale":
        cmd = f"kubectl -n {ns} scale {ref} --replicas={values['replicas']}"
    elif action.operation == "delete-pod":
        cmd = f"kubectl -n {ns} delete pod {values['pod']}"
    else:
        cmd = f"kubectl -n {ns} rollout restart {ref}"
    return f"{cmd}  # cluster {w.cluster}"


class ExecutionManager:
    def __init__(
        self,
        db: Database,
        audit: AuditLog,
        users: UserStore,
        inventory: Inventory,
        catalog: Catalog,
        credentials: Credentials,
        limits: Limits,
        runners: Mapping[str, Runner],
        telemetry: Telemetry | None = None,
        read_only: bool = False,
        kube_runner: KubeRunner | None = None,
    ) -> None:
        self.db = db
        self.audit = audit
        self.users = users
        self.inventory = inventory
        self.catalog = catalog
        self.credentials = credentials
        self.limits = limits
        self.runners = runners
        self.read_only = read_only
        self.telemetry = telemetry or Telemetry()
        # Ligado depois de montar o HealthService (ver web/app.py). Sem ele, runbooks com
        # `verify` terminam com verificação "unavailable".
        self.verifier: Verifier | None = None
        # Também ligado em web/app.py: o retrato dos clusters vem do HealthService.
        self.workloads: WorkloadLookup | None = None
        self.kube_runner = kube_runner or KubeRunner()
        self._global = asyncio.Semaphore(limits.global_concurrency)
        self._tasks: dict[str, asyncio.Task[None]] = {}
        # saída das execuções em andamento, só em memória (GET /api/runs/{id}/live)
        self.live = LiveOutput()

    # --- validação ------------------------------------------------------------

    def _prepare(
        self, user: User, action_id: str, targets: list[str], params: dict[str, Any]
    ) -> Prepared:
        action = self.catalog.get(action_id)
        if action is None:
            raise ExecError(404, "ação desconhecida")
        if not targets:
            raise ExecError(400, "informe ao menos um alvo")
        if len(set(targets)) != len(targets):
            raise ExecError(400, "alvos repetidos")
        if len(targets) > self.limits.max_targets_per_run:
            raise ExecError(400, f"máximo de {self.limits.max_targets_per_run} alvos por execução")
        if action.os == "kubernetes":
            return self._prepare_kube(user, action, targets, params)
        nodes: list[Node] = []
        for name in targets:
            node = self.inventory.get(name)
            if node is None:
                raise ExecError(404, f"alvo fora do inventário: {name!r}")
            if node.os != action.os:
                raise ExecError(400, f"ação {action.id} é para {action.os}; {name} é {node.os}")
            if not action.allows(node):
                raise ExecError(403, f"ação {action.id} não é permitida em {name}")
            if not user.can_execute(node.group, action.id):
                raise ExecError(403, f"sem permissão para {action.id} em {name}")
            nodes.append(node)
        try:
            command = action.render(params)
        except ParamError as exc:
            raise ExecError(400, str(exc)) from None
        timeout = min(action.timeout_s or self.limits.default_timeout_s, self.limits.max_timeout_s)
        return Prepared(action, nodes, command, timeout)

    def _prepare_kube(
        self, user: User, action: Action, targets: list[str], params: dict[str, Any]
    ) -> Prepared:
        """Alvo de runbook de Kubernetes: workload de um namespace liberado, visto no cluster."""
        assert action.operation is not None
        if action.operation == "delete-pod" and len(targets) != 1:
            raise ExecError(400, "recriar pod: um workload por vez")
        workloads: list[Workload] = []
        for target in targets:
            parsed = parse_workload_id(target)
            if parsed is None:
                raise ExecError(400, f"alvo inválido para runbook de kubernetes: {target!r}")
            cluster_name, ns, kind, _ = parsed
            cluster = self.inventory.cluster(cluster_name)
            if cluster is None:
                raise ExecError(404, f"cluster fora do inventário: {cluster_name!r}")
            group = cluster.group_of(ns)
            if group is None:
                raise ExecError(404, f"namespace fora do inventário: {ns!r}")
            if cluster.credential is None:
                raise ExecError(400, f"cluster {cluster_name} é só leitura (sem credencial)")
            if not action.allows_workload(kind, group):
                raise ExecError(403, f"ação {action.id} não é permitida em {target}")
            if not user.can_execute(group, action.id):
                raise ExecError(403, f"sem permissão para {action.id} em {target}")
            w = self.workloads(target) if self.workloads else None
            if w is None:
                raise ExecError(404, f"workload não encontrado no cluster: {target}")
            workloads.append(w)
        try:
            values = action.values(params)
        except ParamError as exc:
            raise ExecError(400, str(exc)) from None
        if action.operation == "delete-pod" and values["pod"] not in {
            p.name for p in workloads[0].pods
        }:
            raise ExecError(404, f"pod {values['pod']} não encontrado em {workloads[0].id}")
        command = "\n".join(kubectl_equivalent(action, w, values) for w in workloads)
        timeout = min(action.timeout_s or self.limits.default_timeout_s, self.limits.max_timeout_s)
        return Prepared(action, [], command, timeout, workloads, values)

    def _target_group(self, target: str) -> str | None:
        """Grupo de um alvo (nó ou workload), pelo inventário."""
        parsed = parse_workload_id(target)
        if parsed is None:
            node = self.inventory.get(target)
            return node.group if node else None
        cluster = self.inventory.cluster(parsed[0])
        return cluster.group_of(parsed[1]) if cluster else None

    def _active_count(self, user_id: int) -> int:
        row = self.db.one(
            "SELECT COUNT(*) AS n FROM runs WHERE requester_id = ? AND status = 'running'",
            (user_id,),
        )
        return int(row["n"]) if row else 0

    def _check_user_limit(self, user_id: int) -> None:
        if self._active_count(user_id) >= self.limits.per_user_concurrency:
            raise ExecError(429, "limite de execuções simultâneas por usuário atingido")

    # --- ciclo de vida ----------------------------------------------------------

    def preview(
        self, user: User, action_id: str, targets: list[str], params: dict[str, Any]
    ) -> dict[str, Any]:
        """O que `submit` rodaria, sem rodar: mesmas validações, comando mascarado."""
        if self.read_only:
            raise ExecError(403, READ_ONLY_MSG)
        prep = self._prepare(user, action_id, targets, params)
        return {
            "action": prep.action.id,
            "targets": prep.targets,
            "command": mask_secrets(prep.command),
            "risk": prep.action.risk,
            "needs_approval": prep.action.needs_approval,
            "timeout_s": prep.timeout_s,
        }

    def submit(
        self, user: User, action_id: str, targets: list[str], params: dict[str, Any]
    ) -> dict[str, Any]:
        if self.read_only:
            raise ExecError(403, READ_ONLY_MSG)
        prep = self._prepare(user, action_id, targets, params)
        status = "pending_approval" if prep.action.needs_approval else "running"
        if status == "running":
            self._check_user_limit(user.id)
        run_id = uuid.uuid4().hex
        self.db.execute(
            "INSERT INTO runs (id, requester_id, action_id, params_json, targets_json, status, "
            "created_at, command) VALUES (?,?,?,?,?,?,?,?)",
            (
                run_id,
                user.id,
                action_id,
                json.dumps(params),
                json.dumps(targets),
                status,
                time.time(),
                mask_secrets(prep.command),
            ),
        )
        self.audit.append(
            "run.requested",
            user.username,
            {
                "run": run_id,
                "action": action_id,
                "risk": prep.action.risk,
                "targets": targets,
                "params": params,
                "command": prep.command,
                "needs_approval": prep.action.needs_approval,
            },
        )
        if status == "running":
            self._start(run_id, user, prep)
        return self.get(user, run_id)

    def approve(self, approver: User, run_id: str) -> dict[str, Any]:
        if self.read_only:  # pedido feito antes de ligar o modo só leitura: não roda mais
            raise ExecError(403, READ_ONLY_MSG)
        row = self._row(run_id)
        if row["status"] != "pending_approval":
            raise ExecError(409, "execução não está aguardando aprovação")
        if row["requester_id"] == approver.id:
            raise ExecError(403, "quem pediu não pode aprovar a própria execução")
        requester = self.users.get(int(row["requester_id"]))
        if requester is None or requester.disabled:
            raise ExecError(409, "solicitante não está mais ativo")
        targets = json.loads(row["targets_json"])
        params = json.loads(row["params_json"])
        # Aprovador precisa ter, ele mesmo, permissão para rodar isso nesses alvos.
        self._prepare(approver, row["action_id"], targets, params)
        # E o solicitante ainda precisa ter (permissões podem ter mudado).
        prep = self._prepare(requester, row["action_id"], targets, params)
        self._check_user_limit(requester.id)
        changed = self.db.execute(
            "UPDATE runs SET status = 'running', approver_id = ? "
            "WHERE id = ? AND status = 'pending_approval'",
            (approver.id, run_id),
        )
        if changed != 1:
            raise ExecError(409, "execução já foi decidida")
        self.audit.append("run.approved", approver.username, {"run": run_id})
        self._start(run_id, requester, prep)
        return self.get(approver, run_id)

    def reject(self, approver: User, run_id: str) -> dict[str, Any]:
        row = self._row(run_id)
        own = row["requester_id"] == approver.id
        if not own:
            targets = json.loads(row["targets_json"])
            self._prepare(approver, row["action_id"], targets, json.loads(row["params_json"]))
        changed = self.db.execute(
            "UPDATE runs SET status = ?, approver_id = ?, finished_at = ? "
            "WHERE id = ? AND status = 'pending_approval'",
            ("cancelled" if own else "rejected", approver.id, time.time(), run_id),
        )
        if changed != 1:
            raise ExecError(409, "execução não está aguardando aprovação")
        self.audit.append(
            "run.cancelled" if own else "run.rejected", approver.username, {"run": run_id}
        )
        return self.get(approver, run_id)

    def cancel(self, user: User, run_id: str) -> dict[str, Any]:
        row = self._row(run_id)
        if row["requester_id"] != user.id and user.role is not Role.ADMIN:
            raise ExecError(403, "só quem pediu ou um admin pode cancelar")
        if row["status"] == "pending_approval":
            return (
                self.reject(user, run_id)
                if row["requester_id"] == user.id
                else self._admin_cancel_pending(user, run_id)
            )
        task = self._tasks.get(run_id)
        if row["status"] not in ("running", "verifying") or task is None:
            raise ExecError(409, "execução não está em andamento")
        task.cancel()
        self.audit.append("run.cancel_requested", user.username, {"run": run_id})
        return self.get(user, run_id)

    def _admin_cancel_pending(self, admin: User, run_id: str) -> dict[str, Any]:
        self.db.execute(
            "UPDATE runs SET status = 'cancelled', finished_at = ? WHERE id = ? "
            "AND status = 'pending_approval'",
            (time.time(), run_id),
        )
        self.audit.append("run.cancelled", admin.username, {"run": run_id})
        return self.get(admin, run_id)

    def _start(self, run_id: str, requester: User, prep: Prepared) -> None:
        self.live.start(run_id, prep.targets)
        task = asyncio.get_running_loop().create_task(self._execute(run_id, requester, prep))
        self._tasks[run_id] = task
        task.add_done_callback(lambda _t: self._tasks.pop(run_id, None))

    async def _execute(self, run_id: str, requester: User, prep: Prepared) -> None:
        try:
            await self._execute_inner(run_id, requester, prep)
        finally:
            self.live.finish(run_id)  # em qualquer saída: quem acompanha recebe o fim

    async def _execute_inner(self, run_id: str, requester: User, prep: Prepared) -> None:
        live = self.live.get(run_id)

        async def one(node: Node) -> TargetResult:
            if live is not None:
                # vale só nesta tarefa (cada alvo roda na sua, pelo gather)
                current_sink.set(live.sink(node.name))
            cred = self.credentials.get(node.credential) if node.credential else None
            if cred is None:
                return TargetResult(node.name, "error", error="credencial não configurada")
            if isinstance(cred, KubernetesCredential):
                return TargetResult(node.name, "error", error="credencial de cluster num nó")
            runner = self.runners.get(node.os)
            if runner is None:
                return TargetResult(node.name, "error", error=f"sem executor para {node.os}")
            async with self._global:
                return await runner.run(
                    node, cred, prep.command, prep.timeout_s, self.limits.max_output_bytes
                )

        async def one_workload(w: Workload) -> TargetResult:
            cluster = self.inventory.cluster(w.cluster)
            name = cluster.credential if cluster else None
            cred = self.credentials.get(name) if name else None
            if not isinstance(cred, KubernetesCredential):
                return TargetResult(w.id, "error", error="credencial do cluster não configurada")
            assert prep.action.operation is not None
            async with self._global:
                return await self.kube_runner.run(
                    w, cred, prep.action.operation, prep.values, prep.timeout_s
                )

        results: list[TargetResult] = []
        started = time.perf_counter()
        attributes: dict[str, str | int] = {
            "obsmap.run.id": run_id,
            "obsmap.action": prep.action.id,
            "obsmap.targets": len(prep.targets),
        }
        with self.telemetry.tracer.start_as_current_span(
            "run.execute", attributes=attributes
        ) as span:
            try:
                results = list(
                    await asyncio.gather(
                        *(one(n) for n in prep.nodes), *(one_workload(w) for w in prep.workloads)
                    )
                )
                status = "succeeded" if all(r.status == "ok" for r in results) else "failed"
            except asyncio.CancelledError:
                results = [TargetResult(t, "cancelled") for t in prep.targets]
                status = "cancelled"
            except Exception as exc:  # falha inesperada: registra e não derruba o painel
                span.record_exception(exc)
                results = [TargetResult(t, "error", error=type(exc).__name__) for t in prep.targets]
                status = "failed"
            span.set_attribute("obsmap.run.status", status)
        elapsed = time.perf_counter() - started
        attrs = {"action": prep.action.id, "status": status}
        self.telemetry.runs.add(1, attrs)
        self.telemetry.run_duration.record(elapsed, attrs)
        log.info(
            "execução finalizada",
            extra={
                "run": run_id,
                "action": prep.action.id,
                "status": status,
                "duration_ms": round(elapsed * 1000),
                "user": requester.username,
            },
        )
        verify = prep.action.verify if status == "succeeded" else None
        self._finish(run_id, requester, status, results, verifying=verify is not None)
        self.live.finish(run_id)  # resultado já no banco: a saída ao vivo acabou
        if verify is not None:
            await self._verify(run_id, requester, prep, verify.accept, verify.timeout_s)

    async def _verify(
        self,
        run_id: str,
        requester: User,
        prep: Prepared,
        accept: frozenset[str],
        timeout_s: int,
    ) -> None:
        """Depois do runbook: o nó voltou ao estado esperado segundo a fonte de dados?"""
        names = prep.targets
        started = time.monotonic()
        nodes: dict[str, str] = {}
        result = "unavailable"
        with self.telemetry.tracer.start_as_current_span(
            "run.verify", attributes={"obsmap.run.id": run_id}
        ) as span:
            try:
                outcome = await self.verifier(names, accept, timeout_s) if self.verifier else None
            except asyncio.CancelledError:
                result = "cancelled"
            except Exception as exc:  # fonte de dados com defeito não derruba a execução
                span.record_exception(exc)
                result = "error"
            else:
                if outcome is not None:
                    passed, nodes = outcome
                    result = "passed" if passed else "failed"
            span.set_attribute("obsmap.verify.result", result)
        verification = {
            "result": result,
            "expect": sorted(accept),
            "nodes": nodes,
            "elapsed_s": round(time.monotonic() - started, 1),
            "timeout_s": timeout_s,
        }
        self.db.execute(
            "UPDATE runs SET status = 'succeeded', verify_json = ? WHERE id = ?",
            (json.dumps(verification), run_id),
        )
        self.telemetry.verifications.add(1, {"action": prep.action.id, "result": result})
        self.audit.append("run.verified", requester.username, {"run": run_id, **verification})
        log.info("verificação pós-runbook", extra={"run": run_id, "result": result})

    def _finish(
        self,
        run_id: str,
        requester: User,
        status: str,
        results: list[TargetResult],
        verifying: bool = False,
    ) -> None:
        # Comandos já rodaram; com `verify`, a execução segue em "verifying" até a conferência.
        self.db.execute(
            "UPDATE runs SET status = ?, finished_at = ?, results_json = ? WHERE id = ?",
            (
                "verifying" if verifying else status,
                time.time(),
                json.dumps([r.to_dict() for r in results]),
                run_id,
            ),
        )
        # Saída não vai para a auditoria (pode conter segredo): só tamanho e hash.
        self.audit.append(
            "run.finished",
            requester.username,
            {
                "run": run_id,
                "status": status,
                "targets": [
                    {
                        "node": r.node,
                        "status": r.status,
                        "exit_code": r.exit_code,
                        "duration_ms": r.duration_ms,
                        "stdout_sha256": hashlib.sha256(r.stdout.encode()).hexdigest(),
                        "stdout_bytes": len(r.stdout.encode()),
                        "error": r.error,
                    }
                    for r in results
                ],
            },
        )

    def mark_interrupted(self) -> int:
        """No boot: execuções que estavam rodando quando o processo morreu."""
        rows = self.db.query("SELECT id FROM runs WHERE status = 'running'")
        for r in rows:
            self.db.execute(
                "UPDATE runs SET status = 'interrupted', finished_at = ? WHERE id = ?",
                (time.time(), r["id"]),
            )
            self.audit.append("run.interrupted", None, {"run": r["id"]})
        # Comandos concluídos, verificação interrompida: a execução em si deu certo.
        verifying = self.db.query("SELECT id FROM runs WHERE status = 'verifying'")
        for r in verifying:
            self.db.execute(
                "UPDATE runs SET status = 'succeeded', verify_json = ? WHERE id = ?",
                (json.dumps({"result": "interrupted"}), r["id"]),
            )
            self.audit.append("run.verified", None, {"run": r["id"], "result": "interrupted"})
        return len(rows) + len(verifying)

    async def shutdown(self) -> None:
        tasks = list(self._tasks.values())
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # --- consulta -------------------------------------------------------------

    def _row(self, run_id: str) -> Any:
        row = self.db.one("SELECT * FROM runs WHERE id = ?", (run_id,))
        if row is None:
            raise ExecError(404, "execução não encontrada")
        return row

    def _access(self, user: User, row: Any) -> str | None:
        """ "full" (com a saída), "summary" (sem a saída) ou None (não vê).

        Vê tudo quem poderia executar o runbook em todos os alvos (e admin, e quem pediu).
        Leitor dos grupos dos alvos acompanha comando, status e quem rodou, mas não a saída:
        ela pode ter dado sensível (IPs, usuários, trechos de configuração).
        """
        if user.role is Role.ADMIN or row["requester_id"] == user.id:
            return "full"
        groups = {
            g for t in json.loads(row["targets_json"]) if (g := self._target_group(t)) is not None
        }
        if not groups:
            return None
        if all(user.can_execute(g, row["action_id"]) for g in groups):
            return "full"
        if user.role.level >= Role.READER.level and all(user.can_view_group(g) for g in groups):
            return "summary"
        return None

    def _view(self, row: Any, access: str = "full") -> dict[str, Any]:
        results = json.loads(row["results_json"]) if row["results_json"] else []
        if access != "full":
            keep = ("node", "status", "exit_code", "duration_ms")
            results = [{k: r.get(k) for k in keep} for r in results]
        requester = self.users.get(int(row["requester_id"]))
        approver = self.users.get(int(row["approver_id"])) if row["approver_id"] else None
        return {
            "id": row["id"],
            "action": row["action_id"],
            "params": mask_data(json.loads(row["params_json"])),
            "command": row["command"],
            "targets": json.loads(row["targets_json"]),
            "status": row["status"],
            "requester": requester.username if requester else None,
            "approver": approver.username if approver else None,
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
            "results": results,
            "output_visible": access == "full",
            "verification": json.loads(row["verify_json"]) if row["verify_json"] else None,
        }

    def get(self, user: User, run_id: str) -> dict[str, Any]:
        row = self._row(run_id)
        access = self._access(user, row)
        if access is None:
            raise ExecError(404, "execução não encontrada")
        return self._view(row, access)

    def list(
        self, user: User, limit: int = 50, before: float | None = None
    ) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 200))
        out: list[dict[str, Any]] = []
        cursor = before if before is not None else float("inf")
        while len(out) < limit:
            rows = self.db.query(
                "SELECT * FROM runs WHERE created_at < ? ORDER BY created_at DESC LIMIT ?",
                (cursor, limit * 2),
            )
            if not rows:
                break
            for r in rows:
                if (access := self._access(user, r)) is not None:
                    out.append(self._view(r, access))
                    if len(out) >= limit:
                        break
            cursor = rows[-1]["created_at"]
        return out

    async def wait(self, run_id: str) -> None:
        """Para testes e para o CLI: aguarda a execução terminar."""
        task = self._tasks.get(run_id)
        if task is not None:
            await asyncio.gather(task, return_exceptions=True)
