"""Regressions for leaks found in the release security review."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from phishtrace import splunk
from phishtrace.cases import CaseService
from phishtrace.config import Settings
from phishtrace.storage import Storage


def test_a_configuration_error_does_not_print_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PHISHTRACE_BACKEND_PORT", "5000")
    monkeypatch.setenv("PHISHTRACE_FRONTEND_PORT", "5000")
    monkeypatch.setenv("PHISHTRACE_VIRUSTOTAL_API_KEY", "synthetic-key-value")
    monkeypatch.setenv("PHISHTRACE_SPLUNK_HEC_TOKEN", "synthetic-token-value")

    with pytest.raises(ValidationError) as caught:
        Settings(_env_file=None)

    text = str(caught.value)
    assert "must be different" in text
    assert "synthetic-key-value" not in text
    assert "synthetic-token-value" not in text


@pytest.mark.parametrize(
    "url",
    [
        "https://:synthetic@collector.test:8088",
        "https://user@collector.test",
        "https://user:synthetic@collector.test",
        "https://@collector.test",
    ],
)
def test_a_splunk_url_carrying_credentials_is_refused(url: str) -> None:
    settings = Settings(_env_file=None, splunk_hec_url=url)

    with pytest.raises(splunk.SplunkError):
        splunk.endpoint(settings)


def test_a_deleted_case_leaves_no_content_in_the_data_directory(tmp_path: Path) -> None:
    storage = Storage(tmp_path)
    storage.initialize()
    service = CaseService(storage, Settings(_env_file=None, data_dir=tmp_path))
    case = service.create(
        b"From: a@x.test\r\nSubject: marker-subject\r\n\r\nmarker-body-text\r\n", "m.eml"
    )

    service.delete(case.id, "synthetic deletion test")

    remaining = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    assert b"marker-body-text" not in remaining
    assert b"marker-subject" not in remaining
