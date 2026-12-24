from types import SimpleNamespace
from typing import Any, cast

from phishtrace import scoring
from phishtrace.models import Analysis, Enrichment, Ioc, Score


def ioc(kind: str, value: str, public: bool = True) -> Ioc:
    return Ioc.model_validate(
        {
            "id": f"{kind}:{value}",
            "type": kind,
            "value": value,
            "defanged": value,
            "sources": [],
            "public": public,
        }
    )


def result(ioc_id: str, status: str, provider: str = "virustotal") -> Enrichment:
    return Enrichment.model_validate(
        {
            "ioc_id": ioc_id,
            "provider": provider,
            "status": status,
            "summary": "synthetic",
            "fetched_at": "2026-01-01T00:00:00+00:00",
        }
    )


def analysis(*iocs: Ioc) -> Analysis:
    return cast(Analysis, SimpleNamespace(iocs=list(iocs)))


def test_each_eligible_indicator_is_counted_once() -> None:
    found = scoring.enrichment_coverage(
        analysis(
            ioc("domain", "a.test"),
            ioc("domain", "a.test"),
            ioc("domain", "b.test"),
            ioc("domain", "c.test"),
            ioc("domain", "d.test"),
            ioc("ipv4", "10.0.0.1", public=False),
            ioc("email", "x@a.test"),
        ),
        [
            result("domain:a.test", "unknown"),
            result("domain:a.test", "failed", "urlhaus"),
            result("domain:b.test", "rate_limited"),
            result("domain:c.test", "missing_credentials"),
            result("ipv4:10.0.0.1", "completed"),
        ],
    )

    assert found.model_dump() == {
        "eligible": 4,
        "completed": 1,
        "failed": 1,
        "unavailable": 1,
        "pending": 1,
        "percent": 25,
    }


def test_no_eligible_indicator_is_not_applicable() -> None:
    assert scoring.enrichment_coverage(analysis(ioc("email", "x@a.test")), []).percent is None


def test_lookups_do_not_change_analysis_coverage() -> None:
    def assessment(intel: str) -> Score:
        areas: list[dict[str, Any]] = [
            {"name": "Sender", "state": "assessed", "detail": ""},
            {"name": "Routing", "state": "missing", "detail": ""},
            {"name": "Threat intelligence", "state": intel, "detail": ""},
        ]
        return Score.model_validate(
            {
                "rule_version": "2.0",
                "total": 0,
                "verdict": "inconclusive",
                "confidence": "low",
                "items": [],
                "gaps": [],
                "coverage": 33,
                "coverage_areas": areas,
            }
        )

    assert assessment("missing").coverage == assessment("assessed").coverage == 50
