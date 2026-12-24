"""Adapter checks against simulated provider replies. No network is used."""

import json
from collections.abc import Mapping

import pytest
from pydantic import SecretStr

from phishtrace import enrichment
from phishtrace.config import Settings
from phishtrace.models import Ioc, IocType, ProviderName


def keyed_settings() -> Settings:
    key = SecretStr("k")
    return Settings(
        _env_file=None, virustotal_api_key=key, abuseipdb_api_key=key, urlhaus_auth_key=key
    )


def ioc(kind: IocType, value: str, public: bool = True) -> Ioc:
    return Ioc(id="0" * 16, type=kind, value=value, defanged=value, sources=[], public=public)


@pytest.mark.parametrize(
    ("provider", "kind", "reply", "expected"),
    [
        (
            "virustotal",
            "domain",
            {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 60}}}},
            "malicious",
        ),
        (
            "abuseipdb",
            "ipv4",
            {"data": {"abuseConfidenceScore": 40, "totalReports": 3}},
            "suspicious",
        ),
        ("urlhaus", "url", {"query_status": "no_results"}, "not_listed"),
        ("phishtank", "url", {"results": {"in_database": False}}, "not_listed"),
    ],
)
def test_reply_is_interpreted(
    provider: ProviderName, kind: IocType, reply: object, expected: str
) -> None:
    seen: list[str] = []

    def send(url: str, _h: Mapping[str, str], _f: Mapping[str, str] | None) -> tuple[int, bytes]:
        seen.append(url)
        return 200, json.dumps(reply).encode()

    value = "http://bad.test/x" if kind == "url" else "8.8.8.8" if kind == "ipv4" else "bad.test"
    settings = keyed_settings()
    result = enrichment.lookup(ioc(kind, value), provider, settings, set(), send)

    assert (result.status, result.assessment) == ("completed", expected)
    assert seen[0].startswith(f"https://{enrichment.DESTINATIONS[provider]}/")


@pytest.mark.parametrize(("code", "body"), [(429, b""), (500, b""), (200, b"<html>")])
def test_problems_are_failures_not_clean_results(code: int, body: bytes) -> None:
    settings = keyed_settings()
    result = enrichment.lookup(
        ioc("domain", "bad.test"), "virustotal", settings, set(), lambda *_: (code, body)
    )

    expected = "rate_limited" if code == 429 else "failed"
    assert (result.status, result.assessment) == (expected, None)


def test_nothing_is_sent_for_private_addresses() -> None:
    def send(*_: object) -> tuple[int, bytes]:
        raise AssertionError("no request expected")

    result = enrichment.lookup(
        ioc("ipv4", "10.0.0.1", public=False),
        "abuseipdb",
        keyed_settings(),
        set(),
        send,
    )

    assert result.status == "unavailable"


def test_the_transport_refuses_other_hosts() -> None:
    with pytest.raises(ValueError, match="not an allowed"):
        enrichment.http_transport("https://evil.example/", {}, None)
