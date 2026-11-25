"""Verificação da demo (CI): o painel executa comandos nos nós por SSH.

Roda DENTRO do container do painel, com o mesmo executor (SSHRunner + TOFU) e a mesma
credencial que o painel usa. O registro de chaves de host vai para um banco temporário.

    docker compose exec -T painel python - stop web-02 < check_ssh.py
    docker compose exec -T painel python - stop:zabbix_agent web-02 < check_ssh.py
"""

import asyncio
import sys
import tempfile
from pathlib import Path

from obsmap.credentials import load_credentials
from obsmap.db import Database
from obsmap.executor.ssh import HostKeyStore, SSHRunner
from obsmap.inventory import load_inventory


async def main(argv: list[str]) -> int:
    inventory = load_inventory(Path("/config/inventory.yaml"))
    creds = load_credentials(Path("/config/credentials.yaml"))
    runner = SSHRunner(HostKeyStore(Database(Path(tempfile.mkdtemp()) / "check.db")))
    if argv:  # ex.: stop web-02  /  restart web-02  /  stop:zabbix_agent web-02
        verb, _, svc = argv[0].partition(":")
        names = argv[1:]
        command = f"demo-svc {verb} {svc or 'node_exporter'}"
    else:
        names, command = [n.name for n in inventory.nodes], "demo-svc status node_exporter"
    ok = True
    for name in names:
        node = inventory.get(name)
        assert node is not None, name
        cred = creds.get(node.credential)
        assert cred is not None, node.credential
        r = await runner.run(node, cred, command, timeout_s=20, max_output=4096)
        print(f"{name}: {r.status} exit={r.exit_code} {r.stdout.strip()} {r.error or ''}")
        ok = ok and r.status == "ok"
    return 0 if ok else 1


sys.exit(asyncio.run(main(sys.argv[1:])))
