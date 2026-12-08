"""Catálogo de runbooks (ações pré-aprovadas).

O navegador nunca envia comando: envia o id da ação e os parâmetros. O servidor valida
cada parâmetro contra o tipo declarado e monta o comando com quoting adequado ao SO.

Além do comando, um runbook declara onde pode rodar (`targets`), quais alertas ele resolve
(`alerts`, para o painel sugerir o runbook no nó em alerta) e como conferir o resultado
(`verify`: depois de rodar, o servidor reconsulta a fonte de dados até o nó voltar ao estado
esperado ou estourar o prazo).

Runbook de Kubernetes (`os: kubernetes`) não tem comando: declara uma `operation` fixa
(rollout-restart, scale, delete-pod), que vira uma chamada conhecida à API do cluster.
"""

from __future__ import annotations

import re
import shlex
import string
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from obsmap.inventory import Name, Node

ActionId = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
ParamName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
AlertName = Annotated[str, StringConstraints(min_length=1, max_length=128)]
MAX_STRING_PARAM = 256
MAX_REPLICAS = 1000

KubeOperation = Literal["rollout-restart", "scale", "delete-pod"]
# Tipos de workload em que cada operação faz sentido (DaemonSet roda um pod por nó: não escala).
KUBE_KINDS: dict[str, frozenset[str]] = {
    "rollout-restart": frozenset({"deployment", "statefulset", "daemonset"}),
    "scale": frozenset({"deployment", "statefulset"}),
    "delete-pod": frozenset({"deployment", "statefulset", "daemonset"}),
}
# Parâmetro implícito do delete-pod: o nome do pod (regra DNS do Kubernetes). O servidor ainda
# confere que o pod é do workload, no retrato do cluster e na própria API.
POD_PARAM: dict[str, Any] = {
    "type": "string",
    "pattern": r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$",
    "description": "Pod a recriar",
}
# Aspas simples tipográficas, que o PowerShell trata como aspas simples.
_PS_SINGLE_QUOTES = tuple(chr(c) for c in (0x2018, 0x2019, 0x201A, 0x201B))


class ParamError(ValueError):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Param(_Strict):
    type: Literal["string", "int", "enum"]
    description: str = ""
    pattern: str | None = None
    choices: list[str] | None = None
    min: int | None = None
    max: int | None = None

    @model_validator(mode="after")
    def _check(self) -> Param:
        if self.type == "string":
            if not self.pattern:
                raise ValueError("parâmetro string exige 'pattern' (regex de allowlist)")
            re.compile(self.pattern)
        if self.type == "enum" and not self.choices:
            raise ValueError("parâmetro enum exige 'choices'")
        return self

    def coerce(self, name: str, value: Any) -> str:
        """Valida e devolve o valor como texto (ainda sem quoting)."""
        if self.type == "int":
            if isinstance(value, bool) or not isinstance(value, int | str):
                raise ParamError(f"{name}: inteiro esperado")
            try:
                n = int(value)
            except ValueError as exc:
                raise ParamError(f"{name}: inteiro esperado") from exc
            if (self.min is not None and n < self.min) or (self.max is not None and n > self.max):
                raise ParamError(f"{name}: fora do intervalo permitido")
            return str(n)
        if not isinstance(value, str):
            raise ParamError(f"{name}: texto esperado")
        if self.type == "enum":
            if value not in (self.choices or []):
                raise ParamError(f"{name}: valor não permitido")
            return value
        if len(value) > MAX_STRING_PARAM or not re.fullmatch(self.pattern or "", value):
            raise ParamError(f"{name}: formato inválido")
        return value


class Targets(_Strict):
    """Onde o runbook pode rodar. Sem `targets` no YAML: em qualquer nó do SO certo.

    Em runbook de Kubernetes, `groups` são os grupos dos namespaces (do inventário)."""

    groups: list[Name] = Field(default_factory=list)
    nodes: list[Name] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check(self) -> Targets:
        if not self.groups and not self.nodes:
            raise ValueError("targets precisa de 'groups' e/ou 'nodes'")
        return self

    def allows(self, node: Node) -> bool:
        return node.group in self.groups or node.name in self.nodes


# Estados de saúde aceitos na verificação. "ok" = verde; "up" = respondendo (não fora do ar
# nem sem dados), útil quando o runbook resolve a queda mas a CPU pode seguir alta.
VERIFY_ACCEPT: dict[str, frozenset[str]] = {
    "ok": frozenset({"ok"}),
    "up": frozenset({"ok", "warning", "critical"}),
}


class Verify(_Strict):
    expect: Literal["ok", "up"] = "ok"
    timeout_s: int = Field(default=60, ge=5, le=900)

    @property
    def accept(self) -> frozenset[str]:
        return VERIFY_ACCEPT[self.expect]


class Action(_Strict):
    id: ActionId
    title: str
    description: str = ""
    os: Literal["linux", "windows", "kubernetes"]
    command: Annotated[str, StringConstraints(min_length=1)] | None = None
    operation: KubeOperation | None = None  # só em os: kubernetes
    params: dict[ParamName, Param] = Field(default_factory=dict)
    risk: Literal["low", "medium", "high"] = "low"
    requires_approval: bool | None = None
    timeout_s: int | None = Field(default=None, ge=1)
    targets: Targets | None = None
    alerts: list[AlertName] = Field(default_factory=list)
    verify: Verify | None = None

    def allows(self, node: Node) -> bool:
        return node.os == self.os and (self.targets is None or self.targets.allows(node))

    def allows_workload(self, kind: str, group: str) -> bool:
        """Runbook de Kubernetes que vale para este tipo de workload neste grupo."""
        return (
            self.operation is not None
            and kind in KUBE_KINDS[self.operation]
            and (self.targets is None or group in self.targets.groups)
        )

    @model_validator(mode="before")
    @classmethod
    def _pod_param(cls, raw: Any) -> Any:
        if isinstance(raw, dict) and raw.get("operation") == "delete-pod":
            if raw.get("params"):
                raise ValueError(
                    f"ação {raw.get('id')}: delete-pod não declara params (o pod é implícito)"
                )
            raw = {**raw, "params": {"pod": POD_PARAM}}
        return raw

    @model_validator(mode="after")
    def _check(self) -> Action:
        if self.os == "kubernetes":
            return self._check_kube()
        if self.command is None or self.operation is not None:
            raise ValueError(f"ação {self.id}: runbook de {self.os} exige command (sem operation)")
        fields = _template_fields(self.command)
        if fields != set(self.params):
            raise ValueError(
                f"ação {self.id}: placeholders {sorted(fields)} não batem com "
                f"params {sorted(self.params)}"
            )
        quoted = _placeholders_in_quotes(self.command, self.os)
        if quoted:
            raise ValueError(
                f"ação {self.id}: placeholder {{{quoted[0]}}} dentro de aspas no comando. "
                "Tire as aspas: o servidor já faz o quoting de cada parâmetro, e aspas em volta "
                'anulam esse quoting (ex.: echo "{x}" executaria $(...) vindo do parâmetro)'
            )
        return self

    def _check_kube(self) -> Action:
        if self.operation is None or self.command is not None:
            raise ValueError(f"ação {self.id}: runbook de kubernetes exige operation (sem command)")
        if self.targets is not None and self.targets.nodes:
            raise ValueError(f"ação {self.id}: runbook de kubernetes usa targets.groups, não nodes")
        if self.operation == "scale":
            spec = self.params.get("replicas")
            if (
                set(self.params) != {"replicas"}
                or spec is None
                or spec.type != "int"
                or spec.min is None
                or spec.max is None
                or spec.min < 0
                or spec.max > MAX_REPLICAS
            ):
                raise ValueError(
                    f"ação {self.id}: scale exige só o parâmetro replicas (int com min >= 0 e "
                    f"max <= {MAX_REPLICAS})"
                )
        elif self.operation == "rollout-restart" and self.params:
            raise ValueError(f"ação {self.id}: rollout-restart não tem parâmetros")
        return self

    @property
    def needs_approval(self) -> bool:
        """Risco alto sempre exige aprovação; `requires_approval` só pode acrescentar."""
        return self.risk == "high" or bool(self.requires_approval)

    def values(self, values: dict[str, Any]) -> dict[str, str]:
        """Parâmetros validados contra os tipos declarados (ainda sem quoting)."""
        unknown = set(values) - set(self.params)
        if unknown:
            raise ParamError(f"parâmetros desconhecidos: {sorted(unknown)}")
        out: dict[str, str] = {}
        for name, spec in self.params.items():
            if name not in values:
                raise ParamError(f"{name}: obrigatório")
            out[name] = spec.coerce(name, values[name])
        return out

    def render(self, values: dict[str, Any]) -> str:
        if self.command is None:
            raise ParamError("runbook sem comando")
        quoted = {k: quote(self.os, v) for k, v in self.values(values).items()}
        return self.command.format(**quoted)

    def public_view(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "os": self.os,
            "operation": self.operation,
            "risk": self.risk,
            "needs_approval": self.needs_approval,
            "params": {k: v.model_dump(exclude_none=True) for k, v in self.params.items()},
            "targets": self.targets.model_dump() if self.targets else None,
            "alerts": self.alerts,
            "verify": self.verify.model_dump() if self.verify else None,
        }


def _template_fields(template: str) -> set[str]:
    out: set[str] = set()
    for _, field_name, spec, conv in string.Formatter().parse(template):
        if field_name is None:
            continue
        if not re.fullmatch(r"[a-z][a-z0-9_]*", field_name) or spec or conv:
            raise ValueError(f"placeholder inválido: {{{field_name}}}")
        out.add(field_name)
    return out


# Família de cada caractere de aspas: abrir com uma e fechar com outra da mesma família.
_DOUBLE_QUOTES = ('"', chr(0x201C), chr(0x201D), chr(0x201E))


def _quote_family(os_name: str, c: str) -> str | None:
    if os_name == "linux":
        return {"'": "s", '"': "d", "`": "b"}.get(c)
    if c == "'" or c in _PS_SINGLE_QUOTES:
        return "s"
    if c in _DOUBLE_QUOTES:
        return "d"
    return None


def _placeholders_in_quotes(template: str, os_name: str) -> list[str]:
    """Placeholders que aparecem dentro de aspas (ou crase, no shell) no template.

    O valor já chega com quoting próprio (`quote`); dentro de outras aspas esse quoting se
    perde: em aspas duplas o shell/PowerShell ainda expande $(...), e em aspas simples o
    valor fecha as aspas do template.
    """
    escape = "\\" if os_name == "linux" else "`"
    bad: list[str] = []
    state: str | None = None  # família das aspas abertas
    i = 0
    while i < len(template):
        c = template[i]
        if template.startswith(("{{", "}}"), i):
            i += 2
            continue
        if c == "{":
            end = template.index("}", i)
            if state is not None:
                bad.append(template[i + 1 : end])
            i = end + 1
            continue
        # escape: fora de aspas e dentro de aspas duplas (em aspas simples é literal)
        if c == escape and state in (None, "d"):
            i += 2
            continue
        family = _quote_family(os_name, c)
        if state is None and family is not None:
            state = family
        elif state is not None and family == state:
            state = None
        i += 1
    return bad


def quote(os_name: str, value: str) -> str:
    if os_name == "linux":
        return shlex.quote(value)
    # PowerShell: string literal entre aspas simples; aspas simples são dobradas.
    # Aspas "inteligentes" também delimitam strings no PowerShell.
    for q in _PS_SINGLE_QUOTES:
        value = value.replace(q, "'")
    return "'" + value.replace("'", "''") + "'"


class Catalog(_Strict):
    actions: list[Action]

    @model_validator(mode="after")
    def _unique(self) -> Catalog:
        ids = [a.id for a in self.actions]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            raise ValueError(f"ações duplicadas: {sorted(dup)}")
        return self

    def get(self, action_id: str) -> Action | None:
        return next((a for a in self.actions if a.id == action_id), None)


def load_catalog(path: Path) -> Catalog:
    with path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return Catalog.model_validate(raw)
