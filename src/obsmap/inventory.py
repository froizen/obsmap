"""Inventário de nós (allowlist). Só é possível agir sobre nós listados aqui."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9._-]{0,62}$")]
Distro = Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{0,31}$")]

# Tipo do nó: só muda o ícone no mapa.
Kind = Literal["server", "vm", "database", "web", "container", "network", "storage"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Group(_Strict):
    description: str = ""


class Node(_Strict):
    name: Name
    group: Name
    os: Literal["linux", "windows"]
    address: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    port: int | None = Field(default=None, ge=1, le=65535)
    credential: Name
    description: str = ""
    kind: Kind = "server"
    distro: Distro | None = None  # ex.: ubuntu, debian, rocky, windows-server
    labels: dict[str, str] = Field(default_factory=dict)

    @property
    def effective_port(self) -> int:
        if self.port is not None:
            return self.port
        return 22 if self.os == "linux" else 5986  # WinRM HTTPS

    def public_view(self) -> dict[str, Any]:
        """O que o navegador vê. Endereço e credencial ficam no servidor."""
        return {
            "name": self.name,
            "group": self.group,
            "os": self.os,
            "kind": self.kind,
            "distro": self.distro,
            "description": self.description,
            "labels": self.labels,
        }


class Inventory(_Strict):
    groups: dict[Name, Group]
    nodes: list[Node]

    @model_validator(mode="after")
    def _check(self) -> Inventory:
        seen: set[str] = set()
        for node in self.nodes:
            if node.name in seen:
                raise ValueError(f"nó duplicado: {node.name}")
            seen.add(node.name)
            if node.group not in self.groups:
                raise ValueError(f"nó {node.name}: grupo '{node.group}' não existe")
        return self

    def get(self, name: str) -> Node | None:
        """Busca por nome exato. Qualquer outra coisa (IP, host) não resolve."""
        return next((n for n in self.nodes if n.name == name), None)


def load_inventory(path: Path) -> Inventory:
    with path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return Inventory.model_validate(raw)
