from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from obsmap.db import Database


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "obsmap.db")
    yield database
    database.close()


@pytest.fixture(autouse=True)
def _sem_obsmap_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Um obsmap.env na raiz do projeto (configuração local) não pode vazar para os testes."""
    monkeypatch.setenv("OBSMAP_ENV_FILE", "none")
