"""Application settings, read from environment variables or the repository-root .env file."""

from pathlib import Path
from typing import Final, Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Deliberately a constant, not a setting: PhishTrace has no authentication and
# must never be reachable from another machine.
LOOPBACK_HOST: Final = "127.0.0.1"

_REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="PHISHTRACE_",
        env_file=_REPO_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
        # A validation error would otherwise print every setting, keys and tokens included.
        hide_input_in_errors=True,
    )

    backend_port: int = Field(default=8000, ge=1024, le=65535)
    frontend_port: int = Field(default=5173, ge=1024, le=65535)

    data_dir: Path = _REPO_ROOT / "data"

    # Secrets stay in the backend process and are never returned by the API.
    virustotal_api_key: SecretStr | None = None
    abuseipdb_api_key: SecretStr | None = None
    urlhaus_auth_key: SecretStr | None = None
    phishtank_app_key: SecretStr | None = None

    # Optional Splunk HTTP Event Collector. Only the server's environment can set these.
    splunk_hec_url: str | None = None
    splunk_hec_token: SecretStr | None = None
    splunk_index: str = ""
    splunk_sourcetype: str = "phishtrace:case"
    splunk_ca_file: str | None = None

    @model_validator(mode="after")
    def _ports_must_differ(self) -> Self:
        if self.backend_port == self.frontend_port:
            raise ValueError("backend_port and frontend_port must be different")
        return self

    @property
    def frontend_origin(self) -> str:
        """The only browser origin allowed to call the API cross-origin."""
        return f"http://{LOOPBACK_HOST}:{self.frontend_port}"
