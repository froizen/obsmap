"""Verificação da demo com Zabbix (CI): o painel lê o Zabbix por HTTPS com o token só leitura.

Roda DENTRO do container do painel, com a mesma configuração (variáveis OBSMAP_*) e o mesmo
código de fonte de dados que o mapa usa. Espera até `limit` segundos que cada nó pedido
fique no estado esperado, segundo a fonte escolhida (zabbix, prometheus ou a mescla).

    docker compose ... exec -T painel python - zabbix up web-01 web-02 db-01 < check_zabbix.py
    docker compose ... exec -T painel python - zabbix down web-02 < check_zabbix.py
"""

import asyncio
import sys
import time

from obsmap.config import load_settings
from obsmap.datasources import build_datasource, build_sources
from obsmap.inventory import load_inventory

LIMIT_S = 240


def show(name, metrics):
    for node, m in sorted(metrics.items()):
        alerts = ", ".join(a.name for a in m.alerts) or "-"
        print(f"  [{name}] {node}: up={m.up} cpu={m.cpu_pct} mem={m.memory_pct} alertas={alerts}")


async def main(argv):
    source, expect, wanted = argv[0], argv[1], argv[2:]
    want_up = {"up": True, "down": False}[expect]
    settings = load_settings()
    nodes = load_inventory(settings.inventory_path).nodes
    if source == "mescla":
        ds = build_datasource(settings)
    else:
        ds = next(s for s in build_sources(settings) if s.name == source)
    if source == "zabbix":
        print("API do Zabbix:", await ds.version())
    deadline = time.monotonic() + LIMIT_S
    while True:
        snap = await ds.fetch(nodes)
        ok = all(snap.metrics[n].up is want_up for n in wanted)
        if ok or time.monotonic() > deadline:
            show(source, snap.metrics)
            for err in snap.partial_errors:
                print("  erro parcial:", err)
            print(("ok: " if ok else "FALHOU: ") + f"{' '.join(wanted)} {expect} segundo {source}")
            return 0 if ok else 1
        await asyncio.sleep(5)


sys.exit(asyncio.run(main(sys.argv[1:])))
