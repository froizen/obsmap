"""Configura o Zabbix da demo pela API e entrega ao painel um token só leitura.

Roda no serviço `zabbix-setup` (docker-compose.zabbix.yml), na rede interna, a cada `up`.
É idempotente: o que já existe é reaproveitado.

1. Troca a senha padrão do Admin (Admin/zabbix) por uma aleatória, guardada em
   /admin/password (volume só deste serviço). Ver: `docker compose ... run --rm
   --entrypoint cat zabbix-setup /admin/password`.
2. Cria o grupo de hosts e um host por nó da demo, com o template oficial
   "Linux by Zabbix agent" e prazos curtos (para a demo reagir rápido).
3. Cria o usuário `obsmap-api`: papel próprio que só libera na API `host.get`, `item.get` e
   `trigger.get` (sem interface web) e permissão de **leitura** só no grupo da demo. Gera
   um token de API para ele e grava em /token/zabbix.token (dono 10001, 0600), que o painel
   lê. O painel nunca usa a conta Admin.
"""

from __future__ import annotations

import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

import httpx

API = os.environ.get("ZBX_API", "http://zabbix-web:8080/api_jsonrpc.php")
NODES = os.environ.get("DEMO_NODES", "web-01 web-02 db-01").split()
GROUP = "obsmap-demo"
TEMPLATE = "Linux by Zabbix agent"
API_USER = "obsmap-api"
ROLE = "obsmap leitura"
# os únicos métodos que o datasource do painel chama (apiinfo.version dispensa token)
API_METHODS = ["host.get", "item.get", "trigger.get"]
TOKEN_NAME = "obsmap-demo"  # noqa: S105 (nome do token, não o token)
# senha de fábrica, pública na documentação do Zabbix: é trocada no primeiro `up`
DEFAULT_ADMIN_PASSWORD = "zabbix"  # noqa: S105
ADMIN_FILE = Path("/admin/password")
TOKEN_FILE = Path("/token/zabbix.token")
PANEL_UID = 10001  # usuário do container do painel

# Prazos curtos só para a demo: o padrão dos templates é de minutos.
HOST_MACROS = [
    {"macro": "{$AGENT.NODATA_TIMEOUT}", "value": "1m"},
    {"macro": "{$AGENT.TIMEOUT}", "value": "1m"},
]


NO_AUTH_METHODS = frozenset({"apiinfo.version", "user.login"})


class ApiError(RuntimeError):
    pass


class Zabbix:
    def __init__(self) -> None:
        self.http = httpx.Client(timeout=15, follow_redirects=False)
        self.auth: str | None = None
        self._id = 0

    def call(self, method: str, params: Any, auth: str | None = None) -> Any:
        self._id += 1
        headers = {"Content-Type": "application/json-rpc"}
        bearer = auth or self.auth
        # Zabbix 8.0 recusa estes métodos com cabeçalho de autorização (inclusive no re-login)
        if bearer and method not in NO_AUTH_METHODS:
            headers["Authorization"] = f"Bearer {bearer}"
        body = {"jsonrpc": "2.0", "method": method, "params": params, "id": self._id}
        r = self.http.post(API, json=body, headers=headers)
        r.raise_for_status()
        data = r.json()
        if "error" in data:
            err = data["error"]
            raise ApiError(f"{method}: {err.get('message')} {err.get('data')}")
        return data["result"]


def wait_api(z: Zabbix, limit_s: float = 300) -> str:
    deadline = time.monotonic() + limit_s
    while True:
        try:
            return str(z.call("apiinfo.version", []))
        except (httpx.HTTPError, ValueError, ApiError) as exc:
            if time.monotonic() > deadline:
                raise SystemExit(
                    f"zabbix-setup: API não respondeu em {limit_s:.0f} s: {exc}"
                ) from exc
            time.sleep(3)


def login(z: Zabbix) -> None:
    """Entra como Admin; na primeira vez troca a senha padrão."""
    saved = ADMIN_FILE.read_text("utf-8").strip() if ADMIN_FILE.exists() else ""
    for password in [p for p in (saved, DEFAULT_ADMIN_PASSWORD) if p]:
        try:
            z.auth = z.call("user.login", {"username": "Admin", "password": password})
        except ApiError:
            continue
        if password == DEFAULT_ADMIN_PASSWORD:
            new = secrets.token_urlsafe(18)
            admin = z.call("user.get", {"output": ["userid"], "filter": {"username": "Admin"}})
            z.call(
                "user.update",
                {
                    "userid": admin[0]["userid"],
                    "current_passwd": DEFAULT_ADMIN_PASSWORD,
                    "passwd": new,
                },
            )
            write_secret(ADMIN_FILE, new, uid=None)
            print("zabbix-setup: senha padrão do Admin trocada (veja /admin/password)")
            z.auth = z.call("user.login", {"username": "Admin", "password": new})
        return
    raise SystemExit("zabbix-setup: não consegui entrar como Admin (senha salva e padrão falharam)")


def write_secret(path: Path, value: str, uid: int | None) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(value + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    if uid is not None:
        os.chown(tmp, uid, uid)
    tmp.replace(path)


def first(result: list[dict[str, Any]], key: str) -> str | None:
    return str(result[0][key]) if result else None


def ensure_group(z: Zabbix) -> str:
    gid = first(
        z.call("hostgroup.get", {"output": ["groupid"], "filter": {"name": [GROUP]}}), "groupid"
    )
    if gid is None:
        gid = str(z.call("hostgroup.create", {"name": GROUP})["groupids"][0])
    return gid


def ensure_hosts(z: Zabbix, gid: str) -> None:
    tid = first(
        z.call("template.get", {"output": ["templateid"], "filter": {"host": [TEMPLATE]}}),
        "templateid",
    )
    if tid is None:
        raise SystemExit(f"zabbix-setup: template '{TEMPLATE}' não encontrado")
    existing = {
        h["host"] for h in z.call("host.get", {"output": ["host"], "filter": {"host": NODES}})
    }
    for name in NODES:
        if name in existing:
            continue
        z.call(
            "host.create",
            {
                "host": name,
                "groups": [{"groupid": gid}],
                "templates": [{"templateid": tid}],
                # agente passivo, achado pelo nome na rede interna do compose
                "interfaces": [
                    {"type": 1, "main": 1, "useip": 0, "ip": "", "dns": name, "port": "10050"}
                ],
                "macros": HOST_MACROS,
            },
        )
        print(f"zabbix-setup: host {name} criado")


def ensure_api_user(z: Zabbix, gid: str) -> str:
    ugid = first(
        z.call("usergroup.get", {"output": ["usrgrpid"], "filter": {"name": ["obsmap leitura"]}}),
        "usrgrpid",
    )
    if ugid is None:
        ugid = str(
            z.call(
                "usergroup.create",
                # permission 2 = só leitura, e só no grupo da demo
                {"name": "obsmap leitura", "hostgroup_rights": [{"id": gid, "permission": 2}]},
            )["usrgrpids"][0]
        )
    role = ensure_role(z)
    uid = first(
        z.call("user.get", {"output": ["userid"], "filter": {"username": API_USER}}), "userid"
    )
    if uid is None:
        uid = str(
            z.call(
                "user.create",
                {
                    "username": API_USER,
                    # senha aleatória e descartada: o acesso é só por token
                    "passwd": secrets.token_urlsafe(24),
                    "roleid": role,
                    "usrgrps": [{"usrgrpid": ugid}],
                },
            )["userids"][0]
        )
        print(f"zabbix-setup: usuário {API_USER} (só leitura) criado")
    else:
        z.call("user.update", {"userid": uid, "roleid": role})
    return uid


def ensure_role(z: Zabbix) -> str:
    """Papel próprio: API ligada só para os métodos que o painel chama, sem interface web.

    Desde o Zabbix 8.0 o acesso à API vem desligado por padrão nos papéis (`api.access`),
    então o papel padrão "User role" não serve. Lista de permissão vale também no 7.0.
    """
    rules = {
        "api.access": 1,
        "api.mode": 1,  # lista de permissão
        "api": API_METHODS,
        "ui.default_access": 0,
    }
    rid = first(z.call("role.get", {"output": ["roleid"], "filter": {"name": [ROLE]}}), "roleid")
    if rid is None:
        rid = str(z.call("role.create", {"name": ROLE, "type": 1, "rules": rules})["roleids"][0])
        print(f"zabbix-setup: papel '{ROLE}' criado (API: {', '.join(API_METHODS)})")
    else:
        z.call("role.update", {"roleid": rid, "rules": rules})
    return rid


def token_works(z: Zabbix, token: str) -> bool:
    try:
        z.call("host.get", {"output": ["hostid"], "limit": 1}, auth=token)
    except (ApiError, httpx.HTTPError):
        return False
    return True


def ensure_token(z: Zabbix, uid: str) -> None:
    if TOKEN_FILE.exists() and token_works(z, TOKEN_FILE.read_text("utf-8").strip()):
        print("zabbix-setup: token do painel já existe e funciona")
        return
    old = z.call(
        "token.get", {"output": ["tokenid"], "filter": {"name": TOKEN_NAME, "userid": uid}}
    )
    if old:
        z.call("token.delete", [t["tokenid"] for t in old])
    tid = z.call("token.create", {"name": TOKEN_NAME, "userid": uid})["tokenids"][0]
    token = z.call("token.generate", [tid])[0]["token"]
    write_secret(TOKEN_FILE, token, uid=PANEL_UID)
    print("zabbix-setup: token só leitura do painel gerado")


def main() -> int:
    z = Zabbix()
    print(f"zabbix-setup: API do Zabbix {wait_api(z)}")
    login(z)
    gid = ensure_group(z)
    ensure_hosts(z, gid)
    uid = ensure_api_user(z, gid)
    ensure_token(z, uid)
    print("zabbix-setup: pronto")
    return 0


if __name__ == "__main__":
    sys.exit(main())
