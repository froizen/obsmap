"""Auditoria append-only com encadeamento de hash.

Cada linha é um JSON com `prev` (hash da linha anterior) e `hash`
(SHA-256 do JSON canônico da própria linha sem o campo `hash`). Alterar, remover ou
reordenar uma linha quebra a cadeia. Truncar o final é detectado comparando com o
último elo gravado no banco (`audit_head`).

Valores sensíveis são mascarados antes de gravar. Saída de comandos nunca é gravada,
só tamanho e hash.

Mais de um processo grava no mesmo arquivo (o painel e o CLI, ex.: `obsmap create-user` com
o painel no ar). Cada gravação pega uma trava de arquivo entre processos e, se o arquivo
mudou desde a última gravação deste processo, relê o último elo do disco antes de encadear.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from obsmap.db import Database
from obsmap.fsutil import create_private_file, ensure_private_dir

log = logging.getLogger("obsmap.audit")

GENESIS = "0" * 64
MASK = "***"

_SENSITIVE_KEY = re.compile(
    r"(pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|credential|private[_-]?key)",
    re.IGNORECASE,
)
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # chave=valor / chave: valor
    (
        re.compile(
            r"(?i)\b([\w-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)[\w-]*)"
            r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
        ),
        rf"\1\2{MASK}",
    ),
    # --password valor / --token=valor
    (
        re.compile(r"(?i)(--?(?:password|passwd|pass|token|secret|api-key|apikey))(\s+|=)(\S+)"),
        rf"\1\2{MASK}",
    ),
    # Authorization: Bearer xxx
    (re.compile(r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)\S+"), rf"\1{MASK}"),
    # https://user:senha@host
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s]+@"), rf"\1{MASK}@"),
    # mysql -pSenha
    (re.compile(r"(\bmysql(?:dump|admin)?\b[^\n]*?\s-p)(\S+)"), rf"\1{MASK}"),
    # chaves de acesso AWS
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), MASK),
]


def mask_secrets(text: str) -> str:
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask_data(value: Any, key: str | None = None) -> Any:
    """Mascara recursivamente: chaves com nome sensível e padrões dentro de strings."""
    if key is not None and _SENSITIVE_KEY.search(key):
        return MASK
    if isinstance(value, dict):
        return {k: mask_data(v, str(k)) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [mask_data(v) for v in value]
    if isinstance(value, str):
        return mask_secrets(value)
    return value


def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def compute_hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _iter_lines_reverse(path: Path, end: int, block: int = 8192) -> Iterator[tuple[int, bytes]]:
    """Itera linhas de trás para frente a partir do byte `end`, devolvendo (offset, linha).

    Lê em blocos: memória proporcional ao tamanho de uma página, não do arquivo.
    """
    with path.open("rb") as f:
        pos = end
        head = b""  # início de linha ainda incompleto (continua à esquerda)
        while pos > 0:
            size = min(block, pos)
            pos -= size
            f.seek(pos)
            chunk = f.read(size) + head
            parts = chunk.split(b"\n")
            head = parts[0]
            cur_end = pos + len(chunk)
            for line in reversed(parts[1:]):
                start = cur_end - len(line)
                if line.strip():
                    yield start, line
                cur_end = start - 1  # pula o \n
        if head.strip():
            yield 0, head


@contextmanager
def _process_lock(path: Path) -> Iterator[None]:
    """Trava exclusiva entre processos (arquivo `<auditoria>.lock`, 0600)."""
    create_private_file(path)
    fd = os.open(path, os.O_RDWR)
    try:
        if sys.platform == "win32":  # só desenvolvimento; produção roda em Linux
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # tenta por até ~10 s
            try:
                yield
            finally:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class AuditPage:
    records: list[dict[str, Any]]
    next_cursor: int | None  # passe como `before` para a página seguinte (mais antiga)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    count: int
    message: str
    bad_line: int | None = None


class AuditLog:
    def __init__(self, path: Path, db: Database | None = None) -> None:
        self.path = path
        self.db = db
        self._lock = threading.Lock()  # threads deste processo
        self._lock_path = path.with_name(path.name + ".lock")  # outros processos
        ensure_private_dir(path.parent)
        create_private_file(path)
        self._seq, self._last_hash = self._read_tail()
        self._size = path.stat().st_size  # tamanho após a última gravação deste processo
        # chamados com o registro já gravado (ex.: notificações); erro neles não afeta a gravação
        self.listeners: list[Callable[[dict[str, Any]], None]] = []

    def _read_tail(self) -> tuple[int, str]:
        size = self.path.stat().st_size
        for _, line in _iter_lines_reverse(self.path, size):
            rec = json.loads(line)
            return int(rec["seq"]), str(rec["hash"])
        return 0, GENESIS

    @contextmanager
    def hold(self) -> Iterator[None]:
        """Segura as mesmas travas das gravações (para um backup consistente com o banco)."""
        with self._lock, _process_lock(self._lock_path):
            yield

    def append(
        self, event: str, actor: str | None, data: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        with self._lock, _process_lock(self._lock_path):
            # outro processo gravou desde a nossa última linha: o último elo está no disco
            if self.path.stat().st_size != self._size:
                self._seq, self._last_hash = self._read_tail()
            record: dict[str, Any] = {
                "seq": self._seq + 1,
                "ts": datetime.now(UTC).isoformat(timespec="milliseconds"),
                "event": event,
                "actor": actor,
                "data": mask_data(data or {}),
                "prev": self._last_hash,
            }
            record["hash"] = compute_hash(record)
            line = _canonical(record) + b"\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | getattr(os, "O_BINARY", 0))
            try:
                os.write(fd, line)
                os.fsync(fd)
            finally:
                os.close(fd)
            self._size = self.path.stat().st_size
            self._seq = record["seq"]
            self._last_hash = record["hash"]
            if self.db is not None:
                self.db.execute(
                    "INSERT INTO audit_head (id, seq, hash) VALUES (1, ?, ?) "
                    "ON CONFLICT(id) DO UPDATE SET seq = excluded.seq, hash = excluded.hash",
                    (self._seq, self._last_hash),
                )
        # fora das travas: um ouvinte lento não segura a gravação de ninguém
        for listener in self.listeners:
            try:
                listener(record)
            except Exception:
                log.exception("ouvinte da auditoria falhou", extra={"event": event})
        return record

    def page(self, before: int | None = None, limit: int = 50) -> AuditPage:
        """Página do mais recente para o mais antigo. `before` é um offset em bytes."""
        limit = max(1, min(limit, 500))
        size = self.path.stat().st_size
        end = size if before is None else max(0, min(before, size))
        if 0 < end < size:  # o cursor sempre aponta para o início de uma linha
            with self.path.open("rb") as f:
                f.seek(end - 1)
                if f.read(1) != b"\n":
                    raise ValueError("cursor de paginação inválido")
        records: list[dict[str, Any]] = []
        last_offset: int | None = None
        for offset, line in _iter_lines_reverse(self.path, end):
            records.append(json.loads(line))
            last_offset = offset
            if len(records) >= limit:
                break
        has_more = len(records) >= limit and last_offset is not None and last_offset > 0
        next_cursor = last_offset if has_more else None
        return AuditPage(records, next_cursor)


def verify(path: Path, db: Database | None = None) -> VerifyResult:
    """Percorre o arquivo em streaming e confere a cadeia inteira."""
    prev = GENESIS
    count = 0
    with path.open("rb") as f:
        for lineno, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                return VerifyResult(False, count, "linha não é JSON válido", lineno)
            if rec.get("prev") != prev:
                return VerifyResult(False, count, "elo quebrado: 'prev' não confere", lineno)
            if rec.get("seq") != count + 1:
                return VerifyResult(False, count, "sequência fora de ordem", lineno)
            if compute_hash(rec) != rec.get("hash"):
                return VerifyResult(
                    False, count, "hash da linha não confere (conteúdo alterado)", lineno
                )
            prev = rec["hash"]
            count += 1
    if db is not None:
        head = db.one("SELECT seq, hash FROM audit_head WHERE id = 1")
        if head is not None and (head["seq"] != count or head["hash"] != prev):
            return VerifyResult(
                False,
                count,
                f"arquivo termina no registro {count}, mas o banco registra {head['seq']} "
                "(truncamento ou substituição)",
            )
    return VerifyResult(True, count, f"{count} registros, cadeia íntegra")
