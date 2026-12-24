import pytest
from pydantic import ValidationError

from phishtrace.config import Settings


def test_defaults(settings: Settings) -> None:
    assert settings.backend_port == 8000
    assert settings.frontend_origin == "http://127.0.0.1:5173"


def test_environment_overrides_ports(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PHISHTRACE_FRONTEND_PORT", "5200")

    assert Settings(_env_file=None).frontend_origin == "http://127.0.0.1:5200"


@pytest.mark.parametrize("port", ["0", "80", "70000", "abc"])
def test_invalid_ports_are_rejected(monkeypatch: pytest.MonkeyPatch, port: str) -> None:
    monkeypatch.setenv("PHISHTRACE_BACKEND_PORT", port)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_ports_must_differ(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PHISHTRACE_BACKEND_PORT", "5173")
    monkeypatch.setenv("PHISHTRACE_FRONTEND_PORT", "5173")

    with pytest.raises(ValidationError, match="must be different"):
        Settings(_env_file=None)
