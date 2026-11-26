"""Backup com o painel no ar: banco e auditoria consistentes entre si e conferidos."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import threading
from pathlib import Path

import pytest

from obsmap import cli
from obsmap.audit import AuditLog, verify
from obsmap.backup import backup
from obsmap.db import Database
from obsmap.security.users import Role, UserStore

SENHA = "senha-bem-comprida-1"


def test_backup_com_gravacoes_concorrentes_fica_integro(tmp_path: Path) -> None:
    db = Database(tmp_path / "data" / "obsmap.db")
    audit = AuditLog(tmp_path / "data" / "audit.log", db)
    UserStore(db).create("ana", SENHA, Role.OPERATOR)
    stop = threading.Event()

    def painel_gravando() -> None:
        i = 0
        while not stop.is_set():
            audit.append("teste", "ana", {"i": i})
            i += 1

    t = threading.Thread(target=painel_gravando)
    t.start()
    try:
        results = [
            backup(db.path, audit.path, tmp_path / "bk", now=1_800_000_000 + n) for n in range(3)
        ]
    finally:
        stop.set()
        t.join()
    for r in results:
        # o último elo do banco copiado bate com o fim da auditoria copiada
        assert r.check.ok, r.check.message
        copy = Database(r.path / "obsmap.db")
        assert UserStore(copy).get_by_username("ana") is not None
        copy.close()
        sums = (r.path / "SHA256SUMS").read_text(encoding="utf-8").split()
        assert sums[0] == hashlib.sha256((r.path / "obsmap.db").read_bytes()).hexdigest()
    assert verify(audit.path, db).ok  # o original segue íntegro
    db.close()


def test_nao_sobrescreve_backup_existente(tmp_path: Path) -> None:
    db = Database(tmp_path / "obsmap.db")
    audit = AuditLog(tmp_path / "audit.log", db)
    audit.append("x", None)
    backup(db.path, audit.path, tmp_path / "bk", now=1_800_000_000)
    with pytest.raises(FileExistsError):
        backup(db.path, audit.path, tmp_path / "bk", now=1_800_000_000)
    db.close()


@pytest.mark.skipif(sys.platform == "win32", reason="modo POSIX")
def test_backup_privado(tmp_path: Path) -> None:
    db = Database(tmp_path / "obsmap.db")
    audit = AuditLog(tmp_path / "audit.log", db)
    r = backup(db.path, audit.path, tmp_path / "bk")
    assert stat.S_IMODE(os.stat(r.path).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(r.path / "obsmap.db").st_mode) == 0o600
    db.close()


def test_cli_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    data = tmp_path / "data"
    monkeypatch.setenv("OBSMAP_DATA_DIR", str(data))
    db = Database(data / "obsmap.db")
    AuditLog(data / "audit.log", db).append("app.started", None)
    db.close()
    assert cli.main(["backup", str(tmp_path / "bk")]) == 0
    out = capsys.readouterr().out
    assert "conferido: 1 registros" in out and "obsmap-" in out
