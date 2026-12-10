"""Mapeamento do SSO (sso.yaml): grupos do provedor de identidade -> papel e permissões.

Quem não casa com nenhum mapeamento não entra. Quem casa com vários fica com o maior papel e
a união dos grupos e das ações. O arquivo é validado no boot, como o inventário: grupo de
servidores que não existe ou ação fora do catálogo derrubam a configuração.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError

from obsmap.security.users import WILDCARD, Role

Text = Annotated[str, StringConstraints(min_length=1, max_length=256, strip_whitespace=True)]


class SsoError(ValueError):
    pass


class Mapping(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    idp_group: Text
    # a tela (TV) não entra por SSO: continua conta local, com sessão própria
    role: Literal["reader", "operator", "admin"]
    groups: list[Text] = Field(default_factory=list)
    actions: list[Text] = Field(default_factory=list)


class SsoMappings(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    mappings: Annotated[list[Mapping], Field(min_length=1, max_length=500)]

    def check(self, groups: Collection[str], actions: Collection[str] | None) -> None:
        """Grupos precisam existir no inventário; ações, no catálogo (se ele foi carregado)."""
        for m in self.mappings:
            for g in m.groups:
                if g != WILDCARD and g not in groups:
                    raise SsoError(f"sso.yaml: {m.idp_group}: grupo '{g}' não existe no inventário")
            if actions is None:
                continue  # modo só leitura: o catálogo nem é carregado
            for a in m.actions:
                if a != WILDCARD and a not in actions:
                    raise SsoError(f"sso.yaml: {m.idp_group}: ação '{a}' não existe no catálogo")

    def resolve(self, idp_groups: Iterable[str]) -> Grant | None:
        """Papel e permissões para quem está nestes grupos do provedor; None = não entra."""
        member = set(idp_groups)
        hits = [m for m in self.mappings if m.idp_group in member]
        if not hits:
            return None
        role = max((Role(m.role) for m in hits), key=lambda r: r.level)
        groups = sorted({g for m in hits for g in m.groups})
        actions = sorted({a for m in hits for a in m.actions})
        return Grant(role=role, groups=groups, actions=actions)


@dataclass(frozen=True)
class Grant:
    role: Role
    groups: list[str]
    actions: list[str]


def load_mappings(path: Path) -> SsoMappings:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SsoError(f"não consegui ler o sso.yaml ({path}): {exc.strerror}") from None
    except yaml.YAMLError as exc:
        raise SsoError(f"sso.yaml inválido: {exc}") from None
    try:
        return SsoMappings.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(p) for p in first["loc"])
        raise SsoError(f"sso.yaml: {where}: {first['msg']}") from None
