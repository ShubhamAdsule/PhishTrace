"""Outbound TLS trust. No test here opens a network connection."""

import ssl
import urllib.error
from pathlib import Path

import certifi
import pytest
from pydantic import SecretStr

from phishtrace import enrichment, splunk, tls
from phishtrace.config import Settings
from phishtrace.models import Ioc

CANARY = "canary-api-key"


def certificate_error() -> urllib.error.URLError:
    reason = ssl.SSLCertVerificationError(1, "certificate verify failed")
    reason.verify_message = "unable to get local issuer certificate"
    return urllib.error.URLError(reason)


def test_default_context_verifies_and_includes_certifi() -> None:
    found = tls.context()

    assert found.verify_mode == ssl.CERT_REQUIRED
    assert found.check_hostname is True
    bundled = ssl.create_default_context(cafile=certifi.where()).get_ca_certs(binary_form=True)
    system = ssl.create_default_context().get_ca_certs(binary_form=True)
    loaded = set(found.get_ca_certs(binary_form=True))
    assert set(bundled) <= loaded
    assert set(system) <= loaded


def test_custom_ca_file_is_the_only_trust(tmp_path: Path) -> None:
    one = Path(certifi.where()).read_text(encoding="ascii")
    end = "-----END CERTIFICATE-----"
    start = one.index("-----BEGIN CERTIFICATE-----")
    ca = tmp_path / "ca.pem"
    ca.write_text(one[start : one.index(end) + len(end)] + "\n", encoding="ascii")

    found = tls.context(str(ca))

    assert len(found.get_ca_certs()) == 1
    assert found.verify_mode == ssl.CERT_REQUIRED
    assert found.check_hostname is True


def test_certificate_failure_is_explained_without_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*_: object) -> tuple[int, bytes]:
        raise certificate_error()

    settings = Settings(_env_file=None, urlhaus_auth_key=SecretStr(CANARY))
    ioc = Ioc(
        id="domain:example.com",
        type="domain",
        value="example.com",
        defanged="example[.]com",
        sources=[],
        public=True,
    )

    result = enrichment.lookup(ioc, "urlhaus", settings, set(), fail)

    assert result.status == "failed"
    assert "unable to get local issuer certificate" in result.summary
    assert CANARY not in result.summary


def test_splunk_certificate_failure_is_explained_without_the_token() -> None:
    def fail(*_: object) -> tuple[int, bytes]:
        raise certificate_error()

    settings = Settings(
        _env_file=None,
        splunk_hec_url="https://splunk.test:8088",
        splunk_hec_token=SecretStr(CANARY),
    )

    with pytest.raises(splunk.SplunkError, match="certificate verification failed") as caught:
        splunk.post(settings, {}, fail)
    assert CANARY not in str(caught.value)


def test_both_wrapped_and_direct_certificate_errors_are_recognised() -> None:
    wrapped = certificate_error()
    assert isinstance(wrapped.reason, ssl.SSLCertVerificationError)

    assert tls.certificate_problem(wrapped) == tls.certificate_problem(wrapped.reason)
    assert tls.certificate_problem(wrapped.reason) is not None
    assert tls.certificate_problem(TimeoutError()) is None
