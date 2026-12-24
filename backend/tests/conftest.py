from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from phishtrace.config import Settings
from phishtrace.main import create_app


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Settings:
    """Default settings, isolated from the developer's environment and .env file."""
    monkeypatch.delenv("PHISHTRACE_BACKEND_PORT", raising=False)
    monkeypatch.delenv("PHISHTRACE_FRONTEND_PORT", raising=False)
    return Settings(_env_file=None, data_dir=tmp_path)


@pytest.fixture
def client(settings: Settings) -> Iterator[TestClient]:
    with TestClient(create_app(settings), base_url="http://127.0.0.1:8000") as test_client:
        yield test_client
