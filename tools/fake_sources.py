"""Sobe o Prometheus FALSO e o Zabbix FALSO juntos, num terminal só (desenvolvimento).

    python tools/fake_sources.py

    Prometheus falso: http://127.0.0.1:9099   Zabbix falso: http://127.0.0.1:9098
    API Kubernetes falsa: https://127.0.0.1:9097 (junto com o Prometheus; ver fake_kube_api.py)

Controle com `python tools/fake_ctl.py <prometheus|zabbix|ambos> <ação> [nó] [valor]`
ou abrindo as URLs no navegador:

    http://127.0.0.1:9099/control/down/web-02       derruba web-02 no Prometheus
    http://127.0.0.1:9098/control/down/web-02       derruba web-02 no Zabbix
    .../control/up/web-02  .../control/cpu/web-01/96  .../control/disk/db-01/93
    .../control/reset      .../control/state

Use `--only prometheus` ou `--only zabbix` para subir só um. Não use em produção.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import sys
import threading
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).parent
PORTS = {"prometheus": 9099, "zabbix": 9098}


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    if spec is None or spec.loader is None:
        raise SystemExit(f"não achei tools/{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _kube_api(host: str) -> object | None:
    """API Kubernetes falsa (HTTPS), que mexe no cluster do Prometheus falso.

    Opcional: sem a biblioteca `cryptography` (vem com o obsmap) ou com a porta ocupada, só
    avisa. O Prometheus e o Zabbix falsos seguem só com a biblioteca padrão."""
    mod = _load("fake_kube_api")
    try:
        server = mod.serve(host, mod.PORT)
    except ImportError:
        print(
            f"{'kubernetes':<10} falsa DESLIGADA: falta a biblioteca cryptography "
            "(rode com o Python do obsmap, ex.: .venv)",
            flush=True,
        )
        return None
    except OSError as exc:
        print(
            f"{'kubernetes':<10} falsa DESLIGADA: porta {mod.PORT} ocupada ({exc.strerror})",
            flush=True,
        )
        return None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(
        f"{'kubernetes':<10} falsa em https://{host}:{mod.PORT} (CA em tools/.fake-k8s/ca.pem)",
        flush=True,
    )
    return server


def main() -> None:
    ap = argparse.ArgumentParser(description="Prometheus e Zabbix falsos para desenvolvimento")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--only", choices=sorted(PORTS))
    args = ap.parse_args()
    servers = []
    for kind, port in PORTS.items():
        if args.only and args.only != kind:
            continue
        mod = _load(f"fake_{kind}")
        mod.reset()
        try:
            server = mod.Server((args.host, port), mod.Handler)
        except OSError as exc:
            raise SystemExit(
                f"porta {port} ocupada ({exc.strerror}). Já tem um {kind} falso rodando? "
                "Feche o outro terminal (Ctrl+C) e rode de novo."
            ) from None
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        print(
            f"{kind:<10} falso em http://{args.host}:{port}  (controle: /control/down/web-02)",
            flush=True,
        )
        if kind == "prometheus" and (kube := _kube_api(args.host)) is not None:
            servers.append(kube)
    print("Ctrl+C para sair.", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        threading.Event().wait()
    for s in servers:
        s.shutdown()  # type: ignore[attr-defined]


if __name__ == "__main__":
    main()
