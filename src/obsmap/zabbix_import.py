"""Gera um inventário a partir dos hosts do Zabbix (`obsmap import-zabbix`).

Só lê (`host.get`, com o mesmo token só leitura da fonte de dados) e só escreve um arquivo
YAML para a pessoa revisar: nada muda sozinho no painel. O inventário continua sendo a
allowlist, escolhida por alguém.

Para cada host monitorado:

- **nó**: nome técnico do host em minúsculas, sem acento, só `a-z0-9._-` (colisão ganha `-2`);
  `labels.zabbix_host` guarda o nome técnico exato, que é o que liga o nó ao Zabbix;
- **grupo**: o primeiro grupo de hosts (em ordem alfabética) que bate com `--hostgroup`,
  sem o `--strip-prefix`, no mesmo formato de nome. "Discovered hosts" só vale se for o único;
- **sistema**: Windows se algum template ou grupo cita "windows", senão Linux;
- **tipo** (só o ícone): rede para host só com SNMP, banco/web/container por palavra no template;
- **endereço**: a interface principal (agente primeiro), IP ou DNS conforme o host usa;
- **sem credencial**: o nó aparece no mapa e não executa até alguém configurar.
"""

from __future__ import annotations

import fnmatch
import re
import unicodedata
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import yaml

from obsmap.datasources.base import DatasourceError
from obsmap.datasources.zabbix import ZabbixDatasource
from obsmap.inventory import Inventory

DISCOVERED = "discovered hosts"
# interface.type: 1 agente, 2 SNMP, 3 IPMI, 4 JMX
AGENT, SNMP = "1", "2"
KIND_WORDS = (
    (
        "database",
        ("mysql", "mariadb", "postgres", "oracle", "mssql", "sql server", "mongodb", "redis"),
    ),
    ("web", ("nginx", "apache", "iis", "http service")),
    ("container", ("docker", "kubernetes", "podman")),
)


@dataclass
class ImportReport:
    hosts_seen: int = 0
    imported: int = 0
    skipped_no_group: list[str] = field(default_factory=list)
    renamed: list[tuple[str, str]] = field(default_factory=list)  # (host técnico, nó)


def slug(text: str, max_len: int = 63) -> str:
    """Nome válido no inventário: minúsculas, sem acento, só a-z0-9._- (vazio se nada sobrar)."""
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    s = re.sub(r"[^a-z0-9._-]+", "-", ascii_text.lower())
    s = re.sub(r"-{2,}", "-", s).strip("-._")
    return s[:max_len].rstrip("-._")


def _names(items: Any, key: str = "name") -> list[str]:
    return [str(i.get(key, "")) for i in items or [] if isinstance(i, dict)]


def _choose_group(groups: list[str], patterns: list[str]) -> str | None:
    matching = sorted(g for g in groups if any(fnmatch.fnmatchcase(g, p) for p in patterns))
    preferred = [g for g in matching if g.lower() != DISCOVERED]
    candidates = preferred or matching
    return candidates[0] if candidates else None


def _address(host: dict[str, Any]) -> tuple[str, bool]:
    """(endereço, só SNMP?). Interface principal do agente primeiro."""
    interfaces = [i for i in host.get("interfaces") or [] if isinstance(i, dict)]
    ordered = sorted(
        interfaces,
        key=lambda i: (str(i.get("main")) != "1", str(i.get("type")) != AGENT),
    )
    snmp_only = bool(interfaces) and all(str(i.get("type")) == SNMP for i in interfaces)
    for i in ordered:
        value = i.get("ip") if str(i.get("useip", "1")) == "1" else i.get("dns")
        if value:
            return str(value), snmp_only
    return str(host.get("host")), snmp_only


def _kind(templates: list[str], snmp_only: bool) -> str:
    if snmp_only:
        return "network"
    text = " ".join(templates).lower()
    for kind, words in KIND_WORDS:
        if any(w in text for w in words):
            return kind
    return "server"


def build_inventory(
    hosts: list[dict[str, Any]],
    patterns: list[str] | None = None,
    strip_prefix: str = "",
) -> tuple[dict[str, Any], ImportReport]:
    """Monta o dicionário do inventário (validado) a partir do resultado do host.get."""
    patterns = patterns or ["*"]
    report = ImportReport(hosts_seen=len(hosts))
    groups: dict[str, dict[str, str]] = {}
    nodes: list[dict[str, Any]] = []
    used: set[str] = set()
    for host in sorted(hosts, key=lambda h: str(h.get("host", ""))):
        technical = str(host.get("host", ""))
        if not technical:
            continue
        hostgroups = _names(host.get("hostgroups") or host.get("groups"))
        chosen = _choose_group(hostgroups, patterns)
        if chosen is None:
            report.skipped_no_group.append(technical)
            continue
        group_name = chosen[len(strip_prefix) :] if chosen.startswith(strip_prefix) else chosen
        group = slug(group_name) or "sem-grupo"
        groups.setdefault(group, {"description": f"Zabbix: {chosen}"})

        base = slug(technical) or f"host-{host.get('hostid', len(nodes))}"
        name, n = base, 2
        while name in used:
            suffix = f"-{n}"
            name = base[: 63 - len(suffix)] + suffix
            n += 1
        used.add(name)
        if name != technical:
            report.renamed.append((technical, name))

        templates = _names(host.get("parentTemplates"))
        windows = any("windows" in t.lower() for t in templates + hostgroups)
        address, snmp_only = _address(host)
        node: dict[str, Any] = {
            "name": name,
            "group": group,
            "os": "windows" if windows else "linux",
            "kind": _kind(templates, snmp_only),
            "address": address[:253],
        }
        if windows:
            node["distro"] = "windows-server"
        visible = str(host.get("name") or "")
        if visible and visible != technical:
            node["description"] = visible[:200]
        node["labels"] = {"zabbix_host": technical}
        nodes.append(node)
        report.imported += 1

    data = {"groups": dict(sorted(groups.items())), "nodes": nodes}
    Inventory.model_validate(data)  # o que sai daqui o painel aceita
    return data, report


def render(data: dict[str, Any], zabbix_version: str) -> str:
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    header = (
        f"# Gerado por `obsmap import-zabbix` em {when} (API do Zabbix {zabbix_version}).\n"
        "# REVISE antes de usar: este arquivo é a allowlist do painel. Tire o que não deve\n"
        "# aparecer, ajuste grupos, e só acrescente `credential` nos nós que podem executar\n"
        "# runbooks. Rodar o import de novo gera um arquivo novo (não mescla com este).\n\n"
    )
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)
    return header + body


async def fetch_hosts(ds: ZabbixDatasource) -> tuple[list[dict[str, Any]], str]:
    """Hosts monitorados, com grupos, templates e interfaces. Devolve também a versão."""
    version = await ds.version()
    try:
        major, minor = (int(x) for x in version.split(".")[:2])
    except ValueError:
        major, minor = 7, 0
    # Zabbix 6.2 trocou `selectGroups` por `selectHostGroups`
    groups_param = "selectHostGroups" if (major, minor) >= (6, 2) else "selectGroups"
    result = await ds.call(
        "host.get",
        {
            "output": ["hostid", "host", "name"],
            "monitored_hosts": True,
            groups_param: ["name"],
            "selectParentTemplates": ["name"],
            "selectInterfaces": ["type", "main", "useip", "ip", "dns"],
        },
    )
    if not isinstance(result, list):
        raise DatasourceError("host.get não devolveu uma lista")
    return [h for h in result if isinstance(h, dict)], version
