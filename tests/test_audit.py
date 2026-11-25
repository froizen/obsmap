from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from obsmap.audit import AuditLog, _iter_lines_reverse, mask_data, mask_secrets, verify
from obsmap.db import Database


@pytest.fixture
def log(tmp_path: Path, db: Database) -> AuditLog:
    return AuditLog(tmp_path / "audit.log", db)


def _fill(log: AuditLog, n: int) -> None:
    for i in range(n):
        log.append("teste", "alice", {"i": i})


def test_cadeia_integra(log: AuditLog, db: Database) -> None:
    _fill(log, 20)
    r = verify(log.path, db)
    assert r.ok and r.count == 20


def test_continua_cadeia_apos_reabrir(log: AuditLog, db: Database) -> None:
    _fill(log, 3)
    log2 = AuditLog(log.path, db)
    log2.append("depois", "bob")
    assert verify(log.path, db).ok


def test_detecta_linha_alterada(log: AuditLog, db: Database) -> None:
    _fill(log, 5)
    lines = log.path.read_bytes().splitlines(keepends=True)
    rec = json.loads(lines[2])
    rec["actor"] = "mallory"
    lines[2] = json.dumps(rec).encode() + b"\n"
    log.path.write_bytes(b"".join(lines))
    r = verify(log.path, db)
    assert not r.ok and r.bad_line == 3


def test_detecta_linha_removida(log: AuditLog, db: Database) -> None:
    _fill(log, 5)
    lines = log.path.read_bytes().splitlines(keepends=True)
    del lines[1]
    log.path.write_bytes(b"".join(lines))
    r = verify(log.path, db)
    assert not r.ok and r.bad_line == 2


def test_detecta_truncamento_pelo_banco(log: AuditLog, db: Database) -> None:
    _fill(log, 5)
    lines = log.path.read_bytes().splitlines(keepends=True)
    log.path.write_bytes(b"".join(lines[:3]))
    assert verify(log.path).ok  # só o arquivo não percebe...
    r = verify(log.path, db)  # ...mas o elo no banco percebe
    assert not r.ok and "truncamento" in r.message


@pytest.mark.skipif(sys.platform == "win32", reason="modo POSIX")
def test_arquivo_0600(log: AuditLog) -> None:
    assert (os.stat(log.path).st_mode & 0o777) == 0o600


def test_paginacao_do_mais_recente(log: AuditLog) -> None:
    _fill(log, 23)
    seen: list[int] = []
    cursor = None
    pages = 0
    while True:
        page = log.page(before=cursor, limit=10)
        seen.extend(r["data"]["i"] for r in page.records)
        pages += 1
        if page.next_cursor is None:
            break
        cursor = page.next_cursor
    assert seen == list(range(22, -1, -1))
    assert pages == 3


def test_leitura_reversa_com_bloco_pequeno(tmp_path: Path) -> None:
    p = tmp_path / "f"
    linhas = [f"linha-{i}-" + "x" * i for i in range(30)]
    p.write_bytes(("\n".join(linhas) + "\n").encode())
    got = list(_iter_lines_reverse(p, p.stat().st_size, block=7))
    assert [line.decode() for _, line in got] == list(reversed(linhas))
    data = p.read_bytes()
    for offset, line in got:
        assert data[offset : offset + len(line)] == line


def test_auditoria_vazia(log: AuditLog) -> None:
    page = log.page()
    assert page.records == [] and page.next_cursor is None


@pytest.mark.parametrize(
    ("entrada", "segredo"),
    [
        ("mysql -u root -pS3nh4 db", "S3nh4"),
        ("curl -H 'Authorization: Bearer abc.def.ghi' x", "abc.def.ghi"),
        ("export DB_PASSWORD=hunter2hunter2", "hunter2hunter2"),
        ("app --password hunter2 --verbose", "hunter2"),
        ("app --token=xyz123", "xyz123"),
        ("git clone https://user:tok3n@git.exemplo/x.git", "tok3n"),
        ("aws AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
        ("api_key: 'abc def'", "abc def"),
    ],
)
def test_mascara_segredos(entrada: str, segredo: str) -> None:
    saida = mask_secrets(entrada)
    assert segredo not in saida
    assert "***" in saida


def test_nao_mascara_comando_comum() -> None:
    assert mask_secrets("systemctl restart nginx") == "systemctl restart nginx"
    assert mask_secrets("ssh -p 22 host") == "ssh -p 22 host"


def test_mascara_chaves_sensiveis_em_dados(log: AuditLog) -> None:
    rec = log.append("x", "a", {"params": {"password": "p", "service": "nginx"}})
    assert rec["data"]["params"] == {"password": "***", "service": "nginx"}
    assert mask_data({"cmd": "x --token=abc"}) == {"cmd": "x --token=***"}
    assert '"password":"p"' not in log.path.read_text()


def test_dois_processos_gravando_nao_quebram_a_cadeia(tmp_path: Path, db: Database) -> None:
    """Painel no ar + `obsmap create-user` no terminal: cada um com seu AuditLog.

    Antes, cada instância encadeava no último elo que tinha em memória, e o segundo
    gravador bifurcava a cadeia (dois registros com o mesmo `seq`/`prev`).
    """
    path = tmp_path / "audit.log"
    painel = AuditLog(path, db)
    painel.append("app.started", "sistema")
    cli = AuditLog(path, db)  # outro processo, aberto depois
    cli.append("admin.user_created", "cli", {"user": "ana"})
    painel.append("auth.password_ok", "ana")  # o painel não sabia da linha do CLI
    cli.append("admin.totp_reset", "cli", {"user": "ana"})
    result = verify(path, db)
    assert result.ok, result.message
    assert result.count == 4


def test_gravacoes_concorrentes_de_varios_gravadores(tmp_path: Path, db: Database) -> None:
    import threading

    path = tmp_path / "audit.log"
    writers = [AuditLog(path, db) for _ in range(4)]

    def work(log: AuditLog, n: int) -> None:
        for i in range(25):
            log.append("teste", f"w{n}", {"i": i})

    threads = [threading.Thread(target=work, args=(w, n)) for n, w in enumerate(writers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    result = verify(path, db)
    assert result.ok, result.message
    assert result.count == 100
