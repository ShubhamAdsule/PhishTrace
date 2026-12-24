"""Transparent, deterministic risk scoring.

score = sum over categories of min(category cap, sum of rule points), limited to 100.
Each rule counts once, however many times it matched. Gaps never lower the score.
"""

from typing import Literal

from phishtrace.detection import NEW_RULES
from phishtrace.enrichment import SUPPORTED
from phishtrace.models import (
    Analysis,
    Category,
    CoverageArea,
    Enrichment,
    EnrichmentCoverage,
    Finding,
    Score,
    ScoreItem,
    VerdictCode,
)
from phishtrace.rulebook import RULES, SOURCES

RULE_VERSION = "3.0"
CORRELATED_VERSION = "2.0"
LEGACY_VERSION = "1.0"

POINTS: dict[str, int] = {
    "SND-001": 15, "SND-002": 8, "SND-003": 20, "SND-004": 20,
    "SND-005": 20, "SND-006": 10, "SND-007": 20, "SND-008": 20,
    "SND-009": 20, "SND-010": 5, "SND-011": 0, "SND-012": 20, "AUTH-005": 5, "RTE-005": 4,
    "AUTH-001": 12, "AUTH-002": 12, "AUTH-003": 25, "AUTH-004": 10,
    "RTE-001": 4, "RTE-002": 3, "RTE-003": 5, "RTE-004": 3,
    "URL-001": 25, "URL-002": 20, "URL-003": 25, "URL-004": 20, "URL-005": 20,
    "URL-006": 20, "URL-007": 10, "URL-008": 15, "URL-009": 15, "URL-010": 8,
    "URL-011": 5, "URL-012": 3, "URL-013": 8,
    "HTM-001": 25, "HTM-002": 12, "HTM-003": 12, "HTM-004": 15, "HTM-005": 8, "HTM-006": 4,
    "HTM-007": 8, "HTM-008": 0,
    "ATT-001": 45, "ATT-002": 25, "ATT-003": 30, "ATT-004": 25, "ATT-005": 25,
    "ATT-006": 35, "ATT-007": 20, "ATT-008": 15, "ATT-009": 8,
    "ATT-010": 20, "ATT-011": 15, "ATT-012": 15, "ATT-013": 10,
    "TXT-001": 7, "TXT-002": 10, "TXT-003": 6,
    "TI-001": 50, "TI-002": 20,
    "CRD-001": 35, "IMP-001": 20, "BEC-001": 35, "BEC-002": 35, "BEC-003": 35,
    "LNK-001": 15, "ATX-001": 15,
}  # fmt: skip

CATEGORY_CAPS: dict[Category, int] = {
    "sender": 35,
    "authentication": 35,
    "routing": 10,
    "url": 45,
    "html": 30,
    "attachment": 55,
    "content": 15,
    "intel": 60,
}

LIKELY_PHISHING = 65
SUSPICIOUS = 35
LOW_RISK = 15


def intel_findings(analysis: Analysis, enrichments: list[Enrichment]) -> list[Finding]:
    values = {i.id: i.defanged for i in analysis.iocs}
    found = []
    for assessment, rule, title in (
        ("malicious", "TI-001", "Threat intelligence reports an indicator as malicious"),
        ("suspicious", "TI-002", "Threat intelligence reports an indicator as suspicious"),
    ):
        evidence = [
            f"{values.get(e.ioc_id, e.ioc_id)}: {e.provider}: {e.summary}"
            for e in enrichments
            if e.status == "completed" and e.assessment == assessment
        ]
        if evidence:
            found.append(
                Finding(rule_id=rule, title=title, category="intel", evidence=sorted(evidence)[:8])
            )
    return found


def _gaps(analysis: Analysis, enrichments: list[Enrichment]) -> list[str]:
    gaps = []
    if analysis.parse_status == "partial":
        gaps.append("The message was only partly analyzed. See the parsing warnings.")
    missing = [a.method.upper() for a in analysis.auth_summary if a.status == "unknown"]
    if missing:
        gaps.append(f"No {', '.join(missing)} result in the headers.")
    gaps.append("SPF, DKIM and DMARC were read from headers and not verified by PhishTrace.")
    if not enrichments:
        gaps.append("No threat intelligence lookups have been run.")
    else:
        for status, text in (
            ("failed", "failed"),
            ("rate_limited", "were rate limited"),
            ("missing_credentials", "lacked credentials"),
            ("unavailable", "were unavailable"),
            ("unknown", "returned no information"),
        ):
            count = sum(1 for e in enrichments if e.status == status)
            if count:
                gaps.append(f"{count} threat intelligence lookup(s) {text}.")
    return gaps


# Rules that can describe one underlying fact. Only the strongest counts in full.
_SAME_EVIDENCE = (
    ("ATT-001", "ATT-002", "ATT-005"),
    ("HTM-001", "HTM-002"),
    ("BEC-001", "BEC-002", "BEC-003"),
)
# A combination rule already counts the wording it was built from.
_SUBSUMED = {
    "CRD-001": ("TXT-002",),
    "BEC-001": ("TXT-003",),
    "BEC-002": ("TXT-003",),
    "BEC-003": ("TXT-001", "TXT-003"),
}


def _deduplicate(items: list[ScoreItem]) -> None:
    by_rule = {i.rule_id: i for i in items}
    for group in _SAME_EVIDENCE:
        present = sorted(
            (by_rule[r] for r in group if r in by_rule), key=lambda i: (-i.points, i.rule_id)
        )
        for weaker in present[1:]:
            # Attachment rules overlap only when they name exactly the same files.
            if weaker.category == "attachment" and weaker.evidence != present[0].evidence:
                continue
            weaker.points = 0
            weaker.adjustment = f"Same evidence as {present[0].rule_id}"
    for rule, covered in _SUBSUMED.items():
        for other in covered:
            if rule in by_rule and other in by_rule:
                by_rule[other].points = 0
                by_rule[other].adjustment = f"Included in {rule}"
    if "AUTH-003" in by_rule:
        for rule in ("AUTH-001", "AUTH-002"):
            if rule in by_rule:
                by_rule[rule].points //= 2
                by_rule[rule].adjustment = "Halved: DMARC (AUTH-003) already depends on it"


def coverage(analysis: Analysis, enrichments: list[Enrichment]) -> list[CoverageArea]:
    areas: list[CoverageArea] = []

    def add(name: str, applicable: bool, assessed: bool, detail: str) -> None:
        state: Literal["assessed", "not_applicable", "missing"] = (
            "not_applicable" if not applicable else "assessed" if assessed else "missing"
        )
        areas.append(CoverageArea(name=name, state=state, detail=detail))

    sender = analysis.metadata.sender
    add("Sender", True, bool(sender and sender.address), "From address")
    reported = [a.method.upper() for a in analysis.auth_summary if a.status != "unknown"]
    add("Authentication", True, bool(reported), ", ".join(reported) or "No results in headers")
    add("Routing", True, bool(analysis.hops), f"{len(analysis.hops)} Received header(s)")
    add("Links", bool(analysis.urls), True, f"{len(analysis.urls)} link(s)")
    add("HTML", bool(analysis.html_source), True, "Static inspection")
    skipped = [a.filename for a in analysis.attachments if a.notes]
    add(
        "Attachments",
        bool(analysis.attachments),
        not skipped,
        f"Not fully inspected: {', '.join(skipped[:3])}" if skipped else "Static inspection",
    )
    add("Wording", True, bool(analysis.body_text or analysis.html_source), "Message body")
    done = sum(1 for e in enrichments if e.status == "completed")
    add(
        "Threat intelligence",
        any(i.public and i.type != "email" for i in analysis.iocs),
        done > 0,
        f"{done} completed lookup(s)"
        if done
        else ("No lookup returned a result" if enrichments else "Not checked"),
    )
    if analysis.parse_status == "partial":
        add("Complete parsing", True, False, "Parts of the message were not analyzed")
    return areas


def enrichment_coverage(analysis: Analysis, enrichments: list[Enrichment]) -> EnrichmentCoverage:
    """Public indicators that a provider supports. "Not found" is a completed answer."""
    supported = frozenset().union(*SUPPORTED.values())
    eligible = {i.id for i in analysis.iocs if i.public and i.type in supported}
    statuses: dict[str, set[str]] = {ioc_id: set() for ioc_id in eligible}
    for result in enrichments:
        if result.ioc_id in statuses:
            statuses[result.ioc_id].add(result.status)
    counts = {"completed": 0, "failed": 0, "unavailable": 0, "pending": 0}
    for found in statuses.values():
        if found & {"completed", "unknown"}:
            counts["completed"] += 1
        elif found & {"failed", "rate_limited"}:
            counts["failed"] += 1
        elif found:
            counts["unavailable"] += 1
        else:
            counts["pending"] += 1
    percent = round(100 * counts["completed"] / len(eligible)) if eligible else None
    return EnrichmentCoverage(eligible=len(eligible), percent=percent, **counts)


def score(analysis: Analysis, enrichments: list[Enrichment], version: str = RULE_VERSION) -> Score:
    """Deterministic. Version 1.0 predates correlation handling; 2.0 predates combinations."""
    legacy = version == LEGACY_VERSION
    findings = analysis.findings + intel_findings(analysis, enrichments)
    if version in (LEGACY_VERSION, CORRELATED_VERSION):
        findings = [f for f in findings if f.rule_id not in NEW_RULES]
    items = []
    for f in findings:
        points = POINTS.get(f.rule_id, 0)
        description, next_step = RULES.get(f.rule_id, ("", ""))
        severity: Literal["info", "low", "medium", "high", "critical"] = (
            "critical"
            if points >= 40
            else "high"
            if points >= 20
            else "medium"
            if points >= 10
            else "low"
            if points > 0
            else "info"
        )
        items.append(
            ScoreItem(
                rule_id=f.rule_id,
                title=f.title,
                category=f.category,
                points=points,
                rule_points=points,
                evidence=f.evidence,
                description=description,
                severity=severity,
                source=SOURCES[f.category],
                next_step=next_step,
            )
        )
    items.sort(key=lambda i: (-i.points, i.rule_id))
    if not legacy:
        _deduplicate(items)

    # Category caps are applied to the individual items. The 100 ceiling applies to the total.
    remaining = dict(CATEGORY_CAPS)
    if any(i.rule_id.startswith("BEC-") for i in items):
        remaining["content"] = 40  # Room for one request; the other wording rules stay small.
    for item in items:
        counted = min(item.points, remaining[item.category])
        if counted < item.points:
            item.adjustment = "; ".join(filter(None, [item.adjustment, "Category limit reached"]))
        item.points = counted
        remaining[item.category] -= counted
    total = min(100, sum(item.points for item in items))

    areas = [] if legacy else coverage(analysis, enrichments)
    applicable = [a for a in areas if a.state != "not_applicable"]
    covered = None
    if applicable:
        covered = round(100 * sum(a.state == "assessed" for a in applicable) / len(applicable))

    verdict: VerdictCode
    if total >= LIKELY_PHISHING:
        verdict = "likely_phishing"
    elif total >= SUSPICIOUS:
        verdict = "suspicious"
    elif analysis.parse_status == "partial" or (covered is not None and covered < 50):
        verdict = "inconclusive"
    elif total >= LOW_RISK:
        verdict = "low_risk"
    else:
        verdict = "no_strong_indicators"

    strong = {i.category for i in items if i.points >= 8}
    confirmed = any(f.rule_id == "TI-001" for f in findings)
    confidence: Literal["low", "medium", "high"] = "low"
    if confirmed or (len(strong) >= 3 and analysis.parse_status == "completed"):
        confidence = "high"
    elif len(strong) == 2:
        confidence = "medium"
    reasons = [f"{len(strong)} independent evidence categories with meaningful points"]
    reasons.append(
        "A provider corroborates an indicator" if confirmed else "No external corroboration"
    )
    if covered is not None and covered < 50 and not confirmed:
        confidence = "low"
        reasons.append("Held at low because most of the message could not be assessed")

    return Score(
        rule_version=version,
        total=total,
        verdict=verdict,
        confidence=confidence,
        items=items,
        gaps=_gaps(analysis, enrichments),
        coverage=covered,
        coverage_areas=areas,
        confidence_reasons=reasons,
    )
