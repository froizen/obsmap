"""Arquivo de configuração `obsmap.env` (formato CHAVE=valor, como um .env).

Evita espalhar `$env:...` por vários terminais: o CLI lê `./obsmap.env` (ou o arquivo de
`--env-file` / `OBSMAP_ENV_FILE`) antes de carregar a configuração.

Regras:
- só chaves `OBSMAP_*` e `OTEL_*` (o arquivo não mexe em PATH, proxies etc.);
- variável já definida no ambiente **vence** o arquivo (dá para sobrescrever pontualmente);
- o arquivo não deve conter segredo: tokens e senhas ficam em arquivos próprios, apontados
  por `*_FILE`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_NAME = "obsmap.env"
_KEY = re.compile(r"^(OBSMAP|OTEL)_[A-Z0-9_]+$")


class EnvFileError(ValueError):
    pass


@dataclass
class Loaded:
    path: Path
    applied: list[str] = field(default_factory=list)  # chaves aplicadas do arquivo
    kept: list[str] = field(default_factory=list)  # chaves que o ambiente já definia


def parse(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for n, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not sep or not _KEY.match(key):
            raise EnvFileError(f"linha {n}: esperado OBSMAP_...=valor ou OTEL_...=valor")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:  # comentário no fim da linha (fora de aspas)
            value = value.split(" #", 1)[0].rstrip()
        out[key] = value
    return out


def find(explicit: str | None) -> Path | None:
    """Arquivo a usar: --env-file, OBSMAP_ENV_FILE ou ./obsmap.env (se existir). "none" desliga."""
    chosen = explicit or os.environ.get("OBSMAP_ENV_FILE")
    if chosen == "none":  # desliga a leitura (usado nos testes)
        return None
    if chosen:
        path = Path(chosen)
        if not path.is_file():
            raise EnvFileError(f"arquivo de configuração não encontrado: {path}")
        return path
    default = Path(DEFAULT_NAME)
    return default if default.is_file() else None


def load(path: Path) -> Loaded:
    values = parse(path.read_text(encoding="utf-8-sig"))
    loaded = Loaded(path)
    for key, value in values.items():
        if key in os.environ:
            loaded.kept.append(key)
        else:
            os.environ[key] = value
            loaded.applied.append(key)
    return loaded
