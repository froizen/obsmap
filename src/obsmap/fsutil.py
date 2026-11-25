"""Utilitários de arquivo com permissões restritas."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path


def ensure_private_dir(path: Path) -> None:
    """Cria a pasta (e as de cima) com modo 0700. Pasta que já existe não é alterada: ela pode
    ser compartilhada (ex.: OBSMAP_DATA_DIR apontando para um volume montado)."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)


def create_private_file(path: Path) -> None:
    """Cria o arquivo com modo 0600 se ainda não existir; força 0600 se já existir.

    Em POSIX o modo é aplicado já na criação (sem janela 0644). No Windows o chmod
    só controla o bit de leitura; a proteção real vem da ACL do diretório de dados.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o600)
