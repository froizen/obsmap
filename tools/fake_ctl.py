"""Controla o Prometheus/Zabbix FALSOS sem depender de curl (só biblioteca padrão).

    python tools/fake_ctl.py prometheus down web-02     # web-02 cai no Prometheus
    python tools/fake_ctl.py zabbix down db-01          # db-01 cai no Zabbix
    python tools/fake_ctl.py prometheus up web-02       # volta
    python tools/fake_ctl.py prometheus cpu web-01 96   # CPU alta
    python tools/fake_ctl.py zabbix disk app-01 95      # disco cheio
    python tools/fake_ctl.py ambos reset                # tudo normal nas duas fontes
    python tools/fake_ctl.py ambos state                # mostra o estado atual
    python tools/fake_ctl.py k8s crash loja/checkout    # container em CrashLoopBackOff
    python tools/fake_ctl.py k8s ok loja/checkout       # workload volta ao normal

Mesma coisa que abrir http://127.0.0.1:9099/control/down/web-02 no navegador.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any

URLS = {"prometheus": "http://127.0.0.1:9099", "zabbix": "http://127.0.0.1:9098"}
METRICS = ("cpu", "memory", "disk")


def control(base: str, path: str, timeout: float = 5.0) -> dict[str, Any]:
    url = f"{base}/control/{path}"
    if not url.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise ValueError("só controla falsos locais")
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (URL local fixa)
        data: dict[str, Any] = json.load(resp)
        return data


def render(state: dict[str, Any]) -> str:
    lines = [f"  {'nó':<16}{'up':<5}{'cpu':>6}{'mem':>6}{'disco':>7}"]
    for name, v in state.items():
        up = "sim" if v.get("up") else "NÃO"
        lines.append(
            f"  {name.split(':')[0]:<16}{up:<5}{v['cpu']:>5.0f}%{v['memory']:>5.0f}%{v['disk']:>6.0f}%"
        )
    return "\n".join(lines)


def k8s_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="fake_ctl.py k8s", description="Falhas no cluster falso.")
    ap.add_argument("falha", choices=["ok", "crash", "sidecar", "down"])
    ap.add_argument("workload", help="namespace/nome, ex.: loja/checkout")
    args = ap.parse_args(argv)
    ns, _, name = args.workload.partition("/")
    if not ns or not name:
        ap.error("use namespace/nome, ex.: loja/checkout")
    try:
        state = control(URLS["prometheus"], f"k8s/{args.falha}/{ns}/{name}")
    except urllib.error.HTTPError as exc:
        print(f"erro: {json.load(exc).get('error', exc)}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Prometheus falso não responde ({exc}). Ele está rodando?", file=sys.stderr)
        return 1
    for key, fault in state.items():
        print(f"  {key:<24}{fault}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["k8s"]:
        return k8s_main(argv[1:])
    ap = argparse.ArgumentParser(
        description="Controla os falsos (tools/fake_sources.py).", epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )  # fmt: skip
    ap.add_argument("fonte", choices=["prometheus", "zabbix", "ambos"])
    ap.add_argument("acao", choices=["down", "up", "reset", "state", *METRICS])
    ap.add_argument("no", nargs="?", help="nome do nó (ex.: web-02)")
    ap.add_argument("valor", nargs="?", type=float, help="porcentagem, para cpu/memory/disk")
    args = ap.parse_args(argv)

    if args.acao in ("down", "up", *METRICS) and not args.no:
        ap.error(f"'{args.acao}' precisa do nome do nó")
    if args.acao in METRICS and args.valor is None:
        ap.error(f"'{args.acao}' precisa do valor (0 a 100)")
    path = args.acao
    if args.no:
        path += f"/{args.no}"
    if args.valor is not None:
        path += f"/{args.valor:g}"

    fontes = ["prometheus", "zabbix"] if args.fonte == "ambos" else [args.fonte]
    code = 0
    for fonte in fontes:
        try:
            state = control(URLS[fonte], path)
        except urllib.error.HTTPError as exc:
            detail = json.loads(exc.read() or b"{}").get("error", exc.reason)
            print(f"{fonte}: erro: {detail}", file=sys.stderr)
            code = 1
            continue
        except (urllib.error.URLError, TimeoutError) as exc:
            print(
                f"{fonte}: não respondeu em {URLS[fonte]} ({exc}). "
                "O `python tools/fake_sources.py` está rodando?",
                file=sys.stderr,
            )
            code = 1
            continue
        print(f"{fonte}: ok ({path})")
        print(render(state))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
