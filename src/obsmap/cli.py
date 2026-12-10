"""Linha de comando: administração local e verificação de auditoria."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
import time
from collections.abc import Sequence

from obsmap import __version__
from obsmap.actions import Action, load_catalog
from obsmap.audit import AuditLog, verify
from obsmap.config import LOOPBACK_HOSTS, ConfigError, Settings, load_settings
from obsmap.credentials import KubernetesCredential, load_credentials
from obsmap.db import Database
from obsmap.envfile import EnvFileError
from obsmap.envfile import find as find_env_file
from obsmap.envfile import load as load_env_file
from obsmap.inventory import Inventory, load_inventory
from obsmap.security.passwords import WeakPasswordError
from obsmap.security.sessions import SessionStore
from obsmap.security.sso import SsoError, load_mappings
from obsmap.security.users import Role, UserError, UserStore


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _read_password() -> str:
    pw = getpass.getpass("Senha: ")
    if pw != getpass.getpass("Repita a senha: "):
        raise SystemExit("as senhas não conferem")
    return pw


def cmd_create_user(args: argparse.Namespace) -> int:
    settings = load_settings()
    db = Database(settings.db_path)
    try:
        user = UserStore(db).create(
            args.username, _read_password(), Role(args.role), _csv(args.groups), _csv(args.actions)
        )
    except (UserError, WeakPasswordError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    AuditLog(settings.audit_path, db).append(
        "admin.user_created", "cli", {"user": user.username, "role": user.role.value}
    )
    print(f"usuário {user.username} ({user.role.value}) criado")
    if user.role.requires_mfa:
        print("MFA TOTP será exigido no primeiro login.")
    return 0


def cmd_reset_totp(args: argparse.Namespace) -> int:
    settings = load_settings()
    db = Database(settings.db_path)
    users = UserStore(db)
    user = users.get_by_username(args.username)
    if user is None:
        print("usuário não encontrado", file=sys.stderr)
        return 1
    users.reset_totp(user.id)
    SessionStore(db, 0, 0).revoke_all(user.id)
    AuditLog(settings.audit_path, db).append("admin.totp_reset", "cli", {"user": user.username})
    print(f"TOTP de {user.username} resetado; sessões revogadas")
    return 0


def cmd_invite(args: argparse.Namespace) -> int:
    """Gera um link de convite (a pessoa define senha e MFA por ele). Reseta o acesso atual."""
    from obsmap.security.invites import InviteStore

    settings = load_settings()
    db = Database(settings.db_path)
    users = UserStore(db)
    user = users.get_by_username(args.username)
    if user is None:
        print("usuário não encontrado", file=sys.stderr)
        return 1
    users.invalidate_password(user.id)  # a senha antiga (talvez vazada) para de valer
    users.reset_totp(user.id)
    users.set_self_enroll(user.id, False)
    SessionStore(db, 0, 0).revoke_all(user.id)
    token, expires = InviteStore(db).create(user.id, "cli")
    AuditLog(settings.audit_path, db).append(
        "admin.invite_created", "cli", {"user": user.username, "expires_at": expires}
    )
    hours = round((expires - time.time()) / 3600)
    print(f"convite para {user.username} (vale {hours} h, uso único; sessões revogadas):")
    print(f"{settings.public_url.rstrip('/')}/#convite={token}")
    return 0


def cmd_list_users(_args: argparse.Namespace) -> int:
    db = Database(load_settings().db_path)
    for u in UserStore(db).list():
        flags = []
        if u.disabled:
            flags.append("desativado")
        if u.totp_enabled:
            flags.append("mfa")
        print(
            f"{u.username:20} {u.role.value:9} grupos={','.join(sorted(u.groups)) or '-'} "
            f"ações={','.join(sorted(u.actions)) or '-'} {' '.join(flags)}"
        )
    return 0


def cmd_verify_audit(args: argparse.Namespace) -> int:
    settings = load_settings()
    path = args.file or settings.audit_path
    db = None if args.no_db else Database(settings.db_path)
    result = verify(path, db)
    if result.ok:
        print(f"OK: {result.message}")
        return 0
    where = f" (linha {result.bad_line})" if result.bad_line else ""
    print(f"FALHA{where}: {result.message}", file=sys.stderr)
    return 2


def cmd_backup(args: argparse.Namespace) -> int:
    from obsmap.backup import backup

    settings = load_settings()
    result = backup(settings.db_path, settings.audit_path, args.destino)
    print(f"backup em {result.path} (obsmap.db, audit.log, SHA256SUMS)")
    if not result.check.ok:
        print(f"FALHA na conferência da cópia: {result.check.message}", file=sys.stderr)
        return 2
    print(f"conferido: {result.check.message}")
    print("lembrete: credenciais e chaves SSH não entram no backup (guarde no seu cofre)")
    return 0


def _describe_sources(settings: Settings) -> list[str]:
    out = []
    if settings.prometheus.url:
        out.append(f"prometheus ({settings.prometheus.url})")
    if settings.zabbix.url:
        out.append(f"zabbix ({settings.zabbix.url})")
    return out


_METRICS = ("up", "cpu", "memory", "disk")


async def _check_datasource(settings: Settings) -> int:
    from obsmap.datasources import build_sources
    from obsmap.datasources.base import DatasourceError, NodeMetrics
    from obsmap.datasources.composite import merge
    from obsmap.datasources.zabbix import ZabbixDatasource
    from obsmap.health import classify

    inv = load_inventory(settings.inventory_path)
    sources = build_sources(settings)
    if not sources:
        print("nenhuma fonte de dados: defina OBSMAP_PROMETHEUS_URL e/ou OBSMAP_ZABBIX_URL")
        return 1
    print("fontes:", ", ".join(_describe_sources(settings)))
    prom = settings.prometheus
    if prom.url:
        custom = prom.custom_queries()
        print(
            f"[prometheus] label de instância: {prom.instance_label}; consultas: "
            + ", ".join(f"{m} ({'própria' if m in custom else 'padrão'})" for m in _METRICS)
        )
    snaps = []
    ok = True
    for ds in sources:
        try:
            if isinstance(ds, ZabbixDatasource):
                try:
                    print(f"[zabbix] versão da API: {await ds.version()}")
                except DatasourceError as exc:
                    print(f"[zabbix] versão da API indisponível: {exc}")
            snap = await ds.fetch(inv.nodes)
        except DatasourceError as exc:
            print(f"[{ds.name}] FALHA: {exc}")
            ok = False
            continue
        finally:
            await ds.aclose()
        found = sum(1 for m in snap.metrics.values() if m.up is not None)
        print(f"[{ds.name}] ok: {found} de {len(inv.nodes)} nós encontrados")
        for err in snap.partial_errors:
            print(f"[{ds.name}] aviso (parcial): {err}")
        snaps.append(snap)
    if snaps:
        print()
        print(f"{'nó':<14}{'status':<10}{'cpu':>6}{'mem':>6}{'disco':>7}  alertas")
        for node in inv.nodes:
            m = merge([s.metrics.get(node.name, NodeMetrics()) for s in snaps])
            status, _ = classify(m, settings.thresholds)

            def pct(v: float | None) -> str:
                return "-" if v is None else f"{v:.0f}%"

            alerts = ", ".join(f"{a.name} [{a.source}/{a.severity}]" for a in m.alerts) or "-"
            print(
                f"{node.name:<14}{status:<10}{pct(m.cpu_pct):>6}{pct(m.memory_pct):>6}"
                f"{pct(m.disk_pct):>7}  {alerts}"
            )
    if inv.clusters:
        ok = await _check_clusters(settings, inv) and ok
    return 0 if ok else 2


async def _check_clusters(settings: Settings, inv: Inventory) -> bool:
    """Clusters do inventário: o kube-state-metrics responde no Prometheus?"""
    from collections import Counter

    from obsmap.datasources import build_kube
    from obsmap.kubernetes import classify as classify_workload

    kube = build_kube(settings, inv)
    print()
    if kube is None:
        print("[kubernetes] aviso: há clusters no inventário, mas sem OBSMAP_PROMETHEUS_URL")
        return False
    try:
        snaps, _ = await kube.fetch()
    finally:
        await kube.aclose()
    ok = True
    for name, snap in snaps.items():
        if snap.error:
            print(f"[kubernetes] {name}: FALHA, sem dados do kube-state-metrics ({snap.error})")
            ok = False
            continue
        counts = Counter(classify_workload(w)[0] for w in snap.workloads)
        detail = ", ".join(f"{n} {s}" for s, n in sorted(counts.items())) or "nenhum"
        more = " (cortado no limite)" if snap.truncated else ""
        print(f"[kubernetes] {name}: {len(snap.workloads)} workloads{more}: {detail}")
        for err in snap.partial_errors:
            print(f"[kubernetes] {name}: aviso (parcial): {err}")
    return ok


def cmd_check_datasource(_args: argparse.Namespace) -> int:
    return asyncio.run(_check_datasource(load_settings()))


def _describe_notify(settings: Settings) -> str:
    n = settings.notify
    channels = [
        name
        for name, on in (("telegram", n.telegram_token_file), ("webhook", n.webhook_url_file))
        if on is not None
    ]
    if not channels:
        return "nenhuma"
    return f"{' + '.join(channels)} ({', '.join(sorted(n.events))})"


async def _check_notify(settings: Settings) -> int:
    from obsmap.actions import Catalog
    from obsmap.notify import AuditTranslator, Notifier, build_channels, sample_notification

    if not settings.notify.enabled:
        print("notificações: nenhum canal configurado (OBSMAP_NOTIFY_TELEGRAM_* / _WEBHOOK_*)")
        return 1
    print(f"eventos: {', '.join(sorted(settings.notify.events))}")
    notifier = Notifier(
        build_channels(settings.notify),
        settings.notify.events,
        AuditTranslator(settings.public_url, Catalog(actions=[]), lambda _id: None),
    )
    ok = True
    try:
        for ch in notifier.channels:
            result = await notifier.deliver(ch, sample_notification(settings.public_url))
            print(f"[{ch.name}] {'ok' if result == 'ok' else 'FALHA: ' + result}")
            ok = ok and result == "ok"
    finally:
        await notifier.stop()
    return 0 if ok else 1


def cmd_check_notify(_args: argparse.Namespace) -> int:
    return asyncio.run(_check_notify(load_settings()))


def _check_sso(settings: Settings, inv: Inventory, actions: set[str] | None = None) -> None:
    """sso.yaml contra o inventário (e o catálogo, quando ele é carregado)."""
    assert settings.sso.mappings_path is not None
    try:
        mappings = load_mappings(settings.sso.mappings_path)
        mappings.check(set(inv.groups), actions)
    except SsoError as exc:
        raise ConfigError(f"sso: {exc}") from exc
    if actions is None:
        admin_only = settings.local_login == "admin-only"
        login = "só senha de admin e tela" if admin_only else "senha também"
        print(
            f"sso: {settings.sso.issuer} ({len(mappings.mappings)} grupo(s) no sso.yaml, "
            f"MFA {settings.sso.mfa}, {login})"
        )


def cmd_check_config(_args: argparse.Namespace) -> int:
    settings = load_settings()
    inv = load_inventory(settings.inventory_path)
    print(f"inventário: {len(inv.nodes)} nós em {len(inv.groups)} grupos")
    for c in inv.clusters:
        print(f"cluster {c.name}: {len(c.namespaces)} namespace(s), só leitura")
    if inv.clusters and not settings.prometheus.url:
        print("aviso: clusters Kubernetes precisam do Prometheus (OBSMAP_PROMETHEUS_URL)")
    print(f"fonte de dados: {' + '.join(_describe_sources(settings)) or 'nenhuma'}")
    print(f"notificações: {_describe_notify(settings)}")
    if settings.sso.enabled:
        _check_sso(settings, inv)
    if settings.read_only:
        # nem abre runbooks e credenciais: no piloto, esses arquivos podem nem existir
        print("modo só leitura: execução desligada (runbooks e credenciais não são carregados)")
        return 0
    cat = load_catalog(settings.actions_path)
    if settings.sso.enabled:
        _check_sso(settings, inv, {a.id for a in cat.actions})
    creds = load_credentials(settings.credentials_path)
    used = {n.credential for n in inv.nodes if n.credential is not None}
    used |= {c.credential for c in inv.clusters if c.credential is not None}
    missing = sorted(used - set(creds.credentials))
    print(f"ações: {len(cat.actions)}")
    print(f"credenciais: {len(creds.credentials)}")
    if missing:
        print(f"aviso: credenciais referenciadas e não configuradas: {', '.join(missing)}")
    without = [n.name for n in inv.nodes if n.credential is None]
    if without:
        print(
            f"aviso: {len(without)} nó(s) sem credencial (só aparecem no mapa): "
            + ", ".join(without[:10])
        )
    for c in inv.clusters:
        cred = creds.get(c.credential) if c.credential else None
        if cred is not None and not isinstance(cred, KubernetesCredential):
            print(f"aviso: cluster {c.name}: credencial {c.credential} não é do tipo kubernetes")
        elif cred is not None:
            print(f"cluster {c.name}: runbooks agem pela API em {cred.server}")
    names = {n.name for n in inv.nodes}
    for a in cat.actions:
        if a.os == "kubernetes":
            _check_kube_runbook(a, inv)
            continue
        if a.targets is None:
            continue
        unknown = sorted(set(a.targets.groups) - set(inv.groups)) + sorted(
            set(a.targets.nodes) - names
        )
        if unknown:
            print(f"aviso: runbook {a.id} cita alvos fora do inventário: {', '.join(unknown)}")
        if not any(a.allows(n) for n in inv.nodes):
            print(f"aviso: runbook {a.id} não pode rodar em nenhum nó do inventário")
    return 0


def _check_kube_runbook(a: Action, inv: Inventory) -> None:
    groups = set(a.targets.groups) if a.targets else None
    unknown = sorted((groups or set()) - set(inv.groups))
    if unknown:
        print(f"aviso: runbook {a.id} cita grupos fora do inventário: {', '.join(unknown)}")
    if not any(
        c.credential and (groups is None or groups & set(c.namespaces.values()))
        for c in inv.clusters
    ):
        print(f"aviso: runbook {a.id} não pode rodar em nenhum cluster com credencial")


async def _import_zabbix(settings: Settings, args: argparse.Namespace) -> int:
    from pathlib import Path

    from obsmap.datasources.base import DatasourceError
    from obsmap.datasources.zabbix import ZabbixDatasource
    from obsmap.zabbix_import import build_inventory, fetch_hosts, render

    if not settings.zabbix.url:
        print("erro: defina OBSMAP_ZABBIX_URL e OBSMAP_ZABBIX_TOKEN_FILE", file=sys.stderr)
        return 1
    out = None if args.saida == "-" else Path(args.saida)
    if out is not None and out.exists() and not args.force:
        print(f"erro: {out} já existe (use --force para sobrescrever)", file=sys.stderr)
        return 1
    try:
        ds = ZabbixDatasource(settings.zabbix)
    except DatasourceError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 1
    try:
        hosts, version = await fetch_hosts(ds)
    except DatasourceError as exc:
        print(f"erro ao consultar o Zabbix: {exc}", file=sys.stderr)
        return 1
    finally:
        await ds.aclose()
    data, report = build_inventory(hosts, args.hostgroup or ["*"], args.strip_prefix)
    text = render(data, version)
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")
    # o resumo vai para stderr: com `-`, stdout é só o YAML
    log = sys.stderr
    print(f"Zabbix {version}: {report.hosts_seen} hosts monitorados", file=log)
    print(f"importados: {report.imported} nós em {len(data['groups'])} grupos", file=log)
    if report.skipped_no_group:
        sample = ", ".join(report.skipped_no_group[:10])
        print(f"fora do filtro --hostgroup: {len(report.skipped_no_group)} ({sample})", file=log)
    if report.renamed:
        sample = ", ".join(f"{a} -> {b}" for a, b in report.renamed[:5])
        print(
            f"renomeados para o formato do inventário: {len(report.renamed)} ({sample})", file=log
        )
    if out is not None:
        print(f"gravado em {out}: revise antes de apontar OBSMAP_INVENTORY para ele", file=log)
    return 0


def cmd_import_zabbix(args: argparse.Namespace) -> int:
    return asyncio.run(_import_zabbix(load_settings(), args))


async def _import_prometheus(settings: Settings, args: argparse.Namespace) -> int:
    from pathlib import Path

    from obsmap.datasources.base import DatasourceError
    from obsmap.datasources.prometheus import PrometheusDatasource
    from obsmap.prometheus_import import build_inventory, fetch_targets, render

    if not settings.prometheus.url:
        print("erro: defina OBSMAP_PROMETHEUS_URL", file=sys.stderr)
        return 1
    out = None if args.saida == "-" else Path(args.saida)
    if out is not None and out.exists() and not args.force:
        print(f"erro: {out} já existe (use --force para sobrescrever)", file=sys.stderr)
        return 1
    ds = PrometheusDatasource(settings.prometheus)
    try:
        targets, os_ids, windows, nodenames = await fetch_targets(ds)
    except DatasourceError as exc:
        print(f"erro ao consultar o Prometheus: {exc}", file=sys.stderr)
        return 1
    finally:
        await ds.aclose()
    data, report = build_inventory(
        targets, os_ids, windows, nodenames, args.job or ["*"], args.group_label
    )
    if not data["nodes"]:
        print("nenhum alvo importado (confira --job e o label de instância)", file=sys.stderr)
        return 1
    text = render(data, settings.prometheus.url)
    if out is None:
        sys.stdout.write(text)
    else:
        out.write_text(text, encoding="utf-8")
    log = sys.stderr  # o resumo vai para stderr: com `-`, stdout é só o YAML
    jobs = ", ".join(f"{j or '(sem job)'} ({n})" for j, n in sorted(report.jobs.items()))
    print(f"Prometheus: {report.targets_seen} alvos; jobs: {jobs}", file=log)
    print(f"importados: {report.imported} nós em {len(data['groups'])} grupos", file=log)
    if report.skipped_by_job:
        print(f"fora do filtro --job: {report.skipped_by_job}", file=log)
    if out is not None:
        print(f"gravado em {out}: revise antes de apontar OBSMAP_INVENTORY para ele", file=log)
    return 0


def cmd_import_prometheus(args: argparse.Namespace) -> int:
    return asyncio.run(_import_prometheus(load_settings(), args))


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    settings = load_settings()
    tls = bool(args.ssl_certfile and args.ssl_keyfile)
    if args.host not in LOOPBACK_HOSTS and not tls and not args.behind_proxy:
        print(
            "erro: escutar fora de localhost exige TLS (--ssl-certfile/--ssl-keyfile) "
            "ou --behind-proxy com um proxy TLS na frente",
            file=sys.stderr,
        )
        return 1
    # Resumo antes do uvicorn: deixa claro com que configuração o painel subiu.
    sources = " + ".join(_describe_sources(settings)) or "nenhuma (mapa fica cinza)"
    scheme = "https" if tls else "http"
    print(f"obsmap: fonte de dados: {sources}", file=sys.stderr)
    print(f"obsmap: notificações: {_describe_notify(settings)}", file=sys.stderr)
    print(f"obsmap: abrindo em {scheme}://{args.host}:{args.port}", file=sys.stderr)
    uvicorn.run(
        "obsmap.web.app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        ssl_certfile=args.ssl_certfile,
        ssl_keyfile=args.ssl_keyfile,
        proxy_headers=args.behind_proxy,
        forwarded_allow_ips=args.forwarded_allow_ips if args.behind_proxy else None,
        server_header=False,
        # streams ao vivo (SSE) não terminam sozinhos: sem prazo, Ctrl+C/restart esperaria
        timeout_graceful_shutdown=5,
        access_log=False,  # o TelemetryMiddleware já gera o log de acesso em JSON
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="obsmap")
    p.add_argument("--version", action="version", version=f"obsmap {__version__}")
    p.add_argument(
        "--env-file",
        help="arquivo CHAVE=valor com a configuração (padrão: ./obsmap.env, se existir)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("create-user", help="cria usuário (senha pedida no terminal)")
    c.add_argument("username")
    c.add_argument("--role", choices=[r.value for r in Role], required=True)
    c.add_argument(
        "--groups", default="", help="grupos permitidos, separados por vírgula; * = todos"
    )
    c.add_argument(
        "--actions", default="", help="ações permitidas, separadas por vírgula; * = todas"
    )
    c.set_defaults(func=cmd_create_user)

    r = sub.add_parser(
        "reset-totp", help="remove o TOTP de um usuário (recadastro no próximo login)"
    )
    r.add_argument("username")
    r.set_defaults(func=cmd_reset_totp)

    sub.add_parser("list-users").set_defaults(func=cmd_list_users)

    i = sub.add_parser(
        "invite", help="gera link de convite de uso único (a pessoa define senha e MFA)"
    )
    i.add_argument("username")
    i.set_defaults(func=cmd_invite)

    v = sub.add_parser("verify-audit", help="confere a cadeia de hash da auditoria")
    v.add_argument("--file", type=_path, default=None)
    v.add_argument("--no-db", action="store_true", help="não comparar com o último elo do banco")
    v.set_defaults(func=cmd_verify_audit)

    b = sub.add_parser(
        "backup", help="copia banco e auditoria (consistentes, com o painel no ar) e confere"
    )
    b.add_argument("destino", type=_path, help="pasta onde criar obsmap-AAAAMMDD-HHMMSS/")
    b.set_defaults(func=cmd_backup)

    sub.add_parser("check-config", help="valida inventário, ações e credenciais").set_defaults(
        func=cmd_check_config
    )

    sub.add_parser(
        "check-datasource",
        help="consulta a(s) fonte(s) de dados uma vez e mostra o resultado por nó",
    ).set_defaults(func=cmd_check_datasource)

    sub.add_parser(
        "check-notify", help="manda uma notificação de teste para cada canal configurado"
    ).set_defaults(func=cmd_check_notify)

    z = sub.add_parser(
        "import-zabbix",
        help="gera um inventário a partir dos hosts do Zabbix (só lê; você revisa o arquivo)",
    )
    z.add_argument("saida", help="arquivo YAML a criar, ou - para a saída padrão")
    z.add_argument(
        "--hostgroup",
        action="append",
        metavar="PADRÃO",
        help="só hosts destes grupos (curinga *, ex.: 'Infra/*'); pode repetir. Padrão: todos",
    )
    z.add_argument(
        "--strip-prefix",
        default="",
        metavar="TEXTO",
        help="tira este começo do nome do grupo (ex.: 'Infra/' faz 'Infra/Web' virar 'web')",
    )
    z.add_argument("--force", action="store_true", help="sobrescreve o arquivo de saída")
    z.set_defaults(func=cmd_import_zabbix)

    ip = sub.add_parser(
        "import-prometheus",
        help="gera um inventário a partir dos alvos do Prometheus (só lê; você revisa o arquivo)",
    )
    ip.add_argument("saida", help="arquivo YAML a criar, ou - para a saída padrão")
    ip.add_argument(
        "--job",
        action="append",
        metavar="PADRÃO",
        help="só alvos destes jobs (curinga *, ex.: 'node'); pode repetir. Padrão: todos",
    )
    ip.add_argument(
        "--group-label",
        default="job",
        metavar="LABEL",
        help="label que vira o grupo do nó (ex.: team, env). Padrão: job",
    )
    ip.add_argument("--force", action="store_true", help="sobrescreve o arquivo de saída")
    ip.set_defaults(func=cmd_import_prometheus)

    s = sub.add_parser("serve", help="sobe o painel")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    s.add_argument("--ssl-certfile")
    s.add_argument("--ssl-keyfile")
    s.add_argument(
        "--behind-proxy",
        action="store_true",
        default=os.environ.get("OBSMAP_BEHIND_PROXY", "").lower() in {"1", "true", "sim", "yes"},
        help="confia em X-Forwarded-* vindos de --forwarded-allow-ips (proxy TLS na frente)",
    )
    s.add_argument(
        "--forwarded-allow-ips",
        default=os.environ.get("OBSMAP_FORWARDED_ALLOW_IPS", "127.0.0.1"),
        help="IPs do proxy reverso (separados por vírgula); nunca use * com a porta exposta",
    )
    s.set_defaults(func=cmd_serve)
    return p


def _path(value: str) -> object:
    from pathlib import Path

    return Path(value)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        env_path = find_env_file(args.env_file)
        if env_path is not None:
            loaded = load_env_file(env_path)
            note = (
                f" ({len(loaded.kept)} já definidas no ambiente valem mais)" if loaded.kept else ""
            )
            print(f"obsmap: configuração de {env_path}{note}", file=sys.stderr)
        code: int = args.func(args)
    except EnvFileError as exc:
        print(f"erro no arquivo de configuração: {exc}", file=sys.stderr)
        return 1
    except ConfigError as exc:
        print(f"erro de configuração: {exc}", file=sys.stderr)
        return 1
    return code


if __name__ == "__main__":
    raise SystemExit(main())
