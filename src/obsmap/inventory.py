"""Inventário de nós (allowlist). Só é possível agir sobre nós listados aqui."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import quote, urlsplit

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


# Placeholders aceitos num link: {name}, {group} e {labels.<chave>}. O valor entra codificado.
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
_FIELD = re.compile(r"^(name|group|labels\.[A-Za-z0-9_.-]{1,64})$")


LinkIcon = Literal["grafana", "zabbix", "prometheus", "link"]
_KNOWN_TOOLS: tuple[LinkIcon, ...] = ("grafana", "zabbix", "prometheus")


class Link(_Strict):
    """Atalho para outra ferramenta (Grafana, Zabbix, wiki...), montado por nó no servidor."""

    name: Annotated[str, StringConstraints(min_length=1, max_length=32)]
    url: Annotated[str, StringConstraints(min_length=1, max_length=2048)]
    groups: list[Name] | None = None  # só nestes grupos; ausente = todos
    icon: LinkIcon | None = None  # ausente: deduzido do nome ou da URL

    @property
    def effective_icon(self) -> LinkIcon:
        if self.icon is not None:
            return self.icon
        name, host = self.name.lower(), urlsplit(_PLACEHOLDER.sub("x", self.url)).netloc.lower()
        return next((t for t in _KNOWN_TOOLS if t in name or t in host), "link")

    @model_validator(mode="after")
    def _check(self) -> Link:
        bad = [f for f in _PLACEHOLDER.findall(self.url) if not _FIELD.match(f)]
        if bad:
            raise ValueError(
                f"link {self.name}: placeholder inválido {{{bad[0]}}} "
                "(use {name}, {group} ou {labels.<chave>})"
            )
        rest = _PLACEHOLDER.sub("x", self.url)
        if "{" in rest or "}" in rest:
            raise ValueError(f"link {self.name}: chave sem par na URL")
        parts = urlsplit(rest)
        if parts.scheme not in ("https", "http") or not parts.netloc:
            raise ValueError(f"link {self.name}: a URL precisa começar com https:// (ou http://)")
        return self

    def render(self, node: Node) -> str | None:
        """URL para este nó, ou None se faltar um label que o link usa."""
        if self.groups is not None and node.group not in self.groups:
            return None
        missing = False

        def value(m: re.Match[str]) -> str:
            nonlocal missing
            field = m.group(1)
            if field.startswith("labels."):
                raw = node.labels.get(field.removeprefix("labels."))
                if raw is None:
                    missing = True
                    return ""
            else:
                raw = getattr(node, field)
            return quote(raw, safe="")

        url = _PLACEHOLDER.sub(value, self.url)
        return None if missing else url


class Node(_Strict):
    name: Name
    group: Name
    os: Literal["linux", "windows"]
    address: Annotated[str, StringConstraints(min_length=1, max_length=253)]
    port: int | None = Field(default=None, ge=1, le=65535)
    credential: Name | None = None  # sem credencial: o nó aparece no mapa, mas não executa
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


# Kubernetes: namespace segue a regra de rótulo DNS (RFC 1123); seletor em rótulos do Prometheus.
K8sName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")]
LabelName = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z_][a-zA-Z0-9_]{0,63}$")]
LabelValue = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:/-]{1,128}$")]
MAX_CLUSTERS = 20
MAX_NAMESPACES = 200


class Cluster(_Strict):
    """Cluster Kubernetes lido do kube-state-metrics (via Prometheus).

    Os workloads não ficam no inventário: vêm do Prometheus a cada ciclo. O inventário só
    declara quais namespaces aparecem (allowlist) e a qual grupo cada um pertence, para o RBAC.
    Runbooks só agem nesses namespaces, e só se o cluster tiver `credential`.
    """

    name: Name
    description: str = ""
    # Rótulos que separam este cluster no Prometheus, se ele coleta vários (ex.: {cluster: prod}).
    selector: dict[LabelName, LabelValue] = Field(default_factory=dict, max_length=8)
    namespaces: dict[K8sName, Name] = Field(min_length=1, max_length=MAX_NAMESPACES)
    # Credencial (tipo kubernetes) para os runbooks agirem pela API. Sem ela: só leitura.
    credential: Name | None = None

    def group_of(self, namespace: str) -> str | None:
        """Grupo do namespace, ou None se ele não estiver na allowlist."""
        return self.namespaces.get(namespace)


class Inventory(_Strict):
    groups: dict[Name, Group]
    nodes: list[Node] = Field(default_factory=list)
    links: list[Link] = Field(default_factory=list)
    clusters: list[Cluster] = Field(default_factory=list, max_length=MAX_CLUSTERS)

    @model_validator(mode="after")
    def _check(self) -> Inventory:
        seen: set[str] = set()
        for node in self.nodes:
            if node.name in seen:
                raise ValueError(f"nó duplicado: {node.name}")
            seen.add(node.name)
            if node.group not in self.groups:
                raise ValueError(f"nó {node.name}: grupo '{node.group}' não existe")
        for link in self.links:
            unknown = [g for g in link.groups or [] if g not in self.groups]
            if unknown:
                raise ValueError(f"link {link.name}: grupo '{unknown[0]}' não existe")
        names: set[str] = set()
        for cluster in self.clusters:
            if cluster.name in names:
                raise ValueError(f"cluster duplicado: {cluster.name}")
            names.add(cluster.name)
            for ns, group in cluster.namespaces.items():
                if group not in self.groups:
                    raise ValueError(
                        f"cluster {cluster.name}, namespace {ns}: grupo '{group}' não existe"
                    )
        return self

    def links_for(self, node: Node) -> list[dict[str, str]]:
        return [
            {"name": link.name, "url": url, "icon": link.effective_icon}
            for link in self.links
            if (url := link.render(node)) is not None
        ]

    def get(self, name: str) -> Node | None:
        """Busca por nome exato. Qualquer outra coisa (IP, host) não resolve."""
        return next((n for n in self.nodes if n.name == name), None)

    def cluster(self, name: str) -> Cluster | None:
        return next((c for c in self.clusters if c.name == name), None)


def load_inventory(path: Path) -> Inventory:
    with path.open(encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return Inventory.model_validate(raw)
