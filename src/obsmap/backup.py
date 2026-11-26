"""Backup do painel no ar: banco + auditoria, consistentes entre si, conferidos na hora.

Copiar `obsmap.db` com `cp` enquanto o painel roda pode gerar cópia corrompida (modo WAL), e
copiar a auditoria e o banco em momentos diferentes faz o `verify-audit` acusar truncamento
na restauração (o último elo fica no banco). Aqui:

- o banco é copiado pela API de backup do SQLite (cópia consistente com o banco em uso);
- banco e auditoria são copiados segurando a mesma trava das gravações da auditoria;
- a cópia é conferida (`verify`) antes de dizer que deu certo.

Credenciais e chaves (arquivos apontados por credentials.yaml) NÃO entram: guarde-as no seu
cofre de segredos. Chaves de host TOFU e usuários estão no banco, e entram.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

from obsmap.audit import AuditLog, VerifyResult, verify
from obsmap.db import Database
from obsmap.fsutil import ensure_private_dir


@dataclass(frozen=True)
class BackupResult:
    path: Path
    check: VerifyResult


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def backup(db_path: Path, audit_path: Path, dest: Path, now: float | None = None) -> BackupResult:
    """Cria `dest/obsmap-AAAAMMDD-HHMMSS/` com obsmap.db, audit.log e SHA256SUMS."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    ensure_private_dir(dest)
    target = dest / f"obsmap-{stamp}"
    target.mkdir(mode=0o700)  # falha se já existir: nunca sobrescreve um backup
    db_copy, audit_copy = target / "obsmap.db", target / "audit.log"

    audit = AuditLog(audit_path)
    with audit.hold():  # nenhuma linha nova e nenhum último elo novo durante a cópia
        src = sqlite3.connect(db_path)
        dst = sqlite3.connect(db_copy)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        shutil.copyfile(audit_path, audit_copy)
    for f in (db_copy, audit_copy):
        os.chmod(f, 0o600)
    (target / "SHA256SUMS").write_text(
        "".join(f"{_sha256(f)}  {f.name}\n" for f in (db_copy, audit_copy)), encoding="utf-8"
    )

    check_db = Database(db_copy)
    try:
        result = verify(audit_copy, check_db)
    finally:
        check_db.close()
    return BackupResult(target, result)
