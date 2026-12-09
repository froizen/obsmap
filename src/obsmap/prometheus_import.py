"""Gera um inventário a partir dos alvos do Prometheus (`obsmap import-prometheus`).

Só lê (consultas instantâneas, com o mesmo acesso da fonte de dados) e só escreve um YAML
para a pessoa revisar: nada muda sozinho no painel. O inventário continua sendo a
allowlist, escolhida por alguém.

Para cada alvo de `up` (um por valor do label de instância):

- **nó**: o host do alvo (`web-01:9100` -> `web-01`; URL do blackbox -> o host da URL), ou o
  `nodename` do `node_uname_info` quando existe, no formato do inventário (colisão ganha `-2`);
  `labels.instance` guarda o valor exato, que é o que liga o nó ao Prometheus;
- **grupo**: o label `job` (ou outro, com `--group-label`), no mesmo formato de nome;
- **sistema**: Windows se o alvo tem `windows_os_info` (ou o job cita "windows"), senão Linux;
  a distro vem do `node_os_info` (`ID` do /etc/os-release), quando existe;
- **endereço**: o host do alvo, sem a porta;
- **sem credencial**: o nó aparece no mapa e não executa até alguém configurar.

O mesmo host em vários jobs (node_exporter e blackbox, por exemplo) vira um nó por alvo:
use `--job` para escolher quais entram.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import yaml

from obsmap.datasources.prometheus import PrometheusDatasource
from obsmap.inventory import Inventory
from obsmap.zabbix_import import slug

_DISTRO = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


@dataclass
class ImportReport:
    targets_seen: int = 0
    imported: int = 0
    jobs: dict[str, int] = field(default_factory=dict)  # job -> alvos (antes do filtro)
    skipped_by_job: int = 0
    renamed: list[tuple[str, str]] = field(default_factory=list)  # (instance, nó)


@dataclass
class Target:
    instance: str
    labels: dict[str, str]


def host_of(instance: str) -> str:
    """Host do alvo: tira esquema, caminho e porta (`[::1]:9100` -> `::1`)."""
    if "://" in instance:
        return urlsplit(instance).hostname or instance
    if instance.startswith("["):  # IPv6 com porta
        return instance[1:].split("]", 1)[0]
    head, sep, port = instance.rpartition(":")
    if sep and port.isdigit() and ":" not in head:
        return head
    return instance


def build_inventory(
    targets: list[Target],
    os_ids: dict[str, str] | None = None,
    windows: set[str] | None = None,
    nodenames: dict[str, str] | None = None,
    jobs: list[str] | None = None,
    group_label: str = "job",
    reserved: Collection[str] = (),
) -> tuple[dict[str, Any], ImportReport]:
    """Monta o dicionário do inventário (validado). Chaves dos dicionários: valor da instância.

    `reserved`: nomes de nó que já existem (no inventário atual), para não colidir."""
    os_ids, windows, nodenames = os_ids or {}, windows or set(), nodenames or {}
    patterns = jobs or ["*"]
    report = ImportReport()
    groups: dict[str, dict[str, str]] = {}
    nodes: list[dict[str, Any]] = []
    used: set[str] = set(reserved)
    seen: set[str] = set()
    for t in sorted(targets, key=lambda t: (t.labels.get("job", ""), t.instance)):
        if t.instance in seen:  # mesma instância em duas séries (ex.: dois jobs): a primeira
            continue
        seen.add(t.instance)
        report.targets_seen += 1
        job = t.labels.get("job", "")
        report.jobs[job] = report.jobs.get(job, 0) + 1
        if not any(fnmatch.fnmatchcase(job, p) for p in patterns):
            report.skipped_by_job += 1
            continue
        raw_group = t.labels.get(group_label) or "sem-grupo"
        group = slug(raw_group) or "sem-grupo"
        groups.setdefault(group, {"description": f"Prometheus: {group_label}={raw_group}"})

        host = host_of(t.instance)
        base = slug(nodenames.get(t.instance, "").split(".")[0] or host)
        base = base or slug(t.instance) or f"alvo-{len(nodes) + 1}"
        name, n = base, 2
        while name in used:
            suffix = f"-{n}"
            name = base[: 63 - len(suffix)] + suffix
            n += 1
        used.add(name)
        if name != t.instance:
            report.renamed.append((t.instance, name))

        is_windows = t.instance in windows or "windows" in job.lower()
        node: dict[str, Any] = {
            "name": name,
            "group": group,
            "os": "windows" if is_windows else "linux",
            "address": host[:253],
        }
        distro = "windows-server" if is_windows else os_ids.get(t.instance, "").lower()
        if _DISTRO.match(distro):
            node["distro"] = distro
        node["description"] = f"Prometheus: job {job}"[:200] if job else "Prometheus"
        node["labels"] = {"instance": t.instance}
        nodes.append(node)
        report.imported += 1

    data = {"groups": dict(sorted(groups.items())), "nodes": nodes}
    Inventory.model_validate(data)  # o que sai daqui o painel aceita
    return data, report


def render(data: dict[str, Any], prometheus_url: str) -> str:
    when = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    header = (
        f"# Gerado por `obsmap import-prometheus` em {when} ({prometheus_url}).\n"
        "# REVISE antes de usar: este arquivo é a allowlist do painel. Tire o que não deve\n"
        "# aparecer, ajuste grupos, e só acrescente `credential` nos nós que podem executar\n"
        "# runbooks. Rodar o import de novo gera um arquivo novo (não mescla com este).\n\n"
    )
    body = yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=100)
    return header + body


async def fetch_targets(
    ds: PrometheusDatasource,
) -> tuple[list[Target], dict[str, str], set[str], dict[str, str]]:
    """(alvos de `up`, ID da distro, instâncias Windows, nodename) por valor da instância."""
    label = ds.label

    def by_instance(series: list[dict[str, str]], key: str) -> dict[str, str]:
        return {s[label]: s[key] for s in series if s.get(label) and s.get(key)}

    up = await ds.series("up")
    targets = [Target(s[label], s) for s in up if s.get(label)]
    os_ids = by_instance(await ds.series("node_os_info"), "id")
    nodenames = by_instance(await ds.series("node_uname_info"), "nodename")
    windows = {s[label] for s in await ds.series("windows_os_info") if s.get(label)}
    return targets, os_ids, windows, nodenames
