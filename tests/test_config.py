from pathlib import Path

import pytest

from obsmap.config import ConfigError, Settings
from obsmap.db import Database


def _settings(url: str) -> Settings:
    p = Path("x")
    return Settings(
        data_dir=p, inventory_path=p, actions_path=p, credentials_path=p, public_url=url
    )


@pytest.mark.parametrize(
    "url", ["http://localhost:8000", "http://127.0.0.1", "https://obsmap.exemplo.local"]
)
def test_urls_aceitas(url: str) -> None:
    _settings(url).validate()


@pytest.mark.parametrize("url", ["http://obsmap.exemplo.local", "http://10.0.0.5:8000", "ftp://x"])
def test_http_fora_de_localhost_recusado(url: str) -> None:
    with pytest.raises(ConfigError):
        _settings(url).validate()


def test_banco_cria_schema(tmp_path: Path) -> None:
    db = Database(tmp_path / "sub" / "obsmap.db")
    tabelas = {r["name"] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}
    assert {"users", "grants", "sessions", "login_failures", "host_keys", "runs"} <= tabelas
    db.close()
