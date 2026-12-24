"""Typed models shared by the analysis pipeline, storage, API and reports."""

from typing import Literal

from pydantic import BaseModel, Field, model_validator

Category = Literal[
    "sender", "authentication", "routing", "url", "html", "attachment", "content", "intel"
]
IocType = Literal["url", "domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "message_id"]
VerdictCode = Literal[
    "likely_phishing", "suspicious", "low_risk", "no_strong_indicators", "inconclusive", "benign"
]
CaseStatus = Literal[
    "new", "in_progress", "pending_review", "escalated", "resolved", "closed", "reopened"
]
Category_ = Literal[
    "unclassified",
    "credential_phishing",
    "malicious_attachment",
    "business_email_compromise",
    "qr_phishing",
    "impersonation",
    "suspicious_link",
    "spam",
    "legitimate",
]
Priority = Literal["low", "medium", "high", "critical"]
ProviderName = Literal["virustotal", "abuseipdb", "urlhaus", "phishtank", "rdap", "dns", "asn"]
LookupStatus = Literal[
    "completed", "unknown", "unavailable", "failed", "rate_limited", "missing_credentials"
]


class Finding(BaseModel):
    """One observation. Points are assigned by the scoring rules, not here."""

    rule_id: str
    title: str
    category: Category
    evidence: list[str] = Field(default_factory=list)


class Header(BaseModel):
    name: str
    value: str


class Address(BaseModel):
    name: str
    address: str
    domain: str


class Hop(BaseModel):
    order: int
    from_host: str | None
    from_ip: str | None
    by_host: str | None
    protocol: str | None
    timestamp: str | None
    delay_seconds: int | None
    raw: str
    warnings: list[str] = Field(default_factory=list)


class AuthResult(BaseModel):
    method: str
    result: str
    reported_by: str
    source_header: str
    detail: str


class AuthSummary(BaseModel):
    method: Literal["spf", "dkim", "dmarc"]
    status: Literal["reported", "conflicting", "unknown"]
    results: list[str]


class UrlInfo(BaseModel):
    url: str
    defanged: str
    scheme: str
    host: str
    source: str
    link_text: str | None = None
    flags: list[str] = Field(default_factory=list)


class HtmlFacts(BaseModel):
    present: bool = False
    forms: int = 0
    password_inputs: int = 0
    scripts: int = 0
    iframes: int = 0
    event_handlers: int = 0
    meta_refresh: int = 0
    hidden_elements: int = 0
    remote_resources: int = 0
    tracking_pixels: int = 0
    encoded_blocks: int = 0


class ArchiveEntry(BaseModel):
    name: str
    size: int
    encrypted: bool
    risky: bool


class Attachment(BaseModel):
    filename: str
    declared_type: str
    detected_type: str
    size: int
    md5: str
    sha1: str
    sha256: str
    flags: list[str] = Field(default_factory=list)
    archive_entries: list[ArchiveEntry] = Field(default_factory=list)
    metadata: dict[str, str] = Field(default_factory=dict)
    extracted_urls: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class Ioc(BaseModel):
    id: str
    type: IocType
    value: str
    defanged: str
    sources: list[str]
    public: bool = True
    original: str = ""  # as written in the message, before normalization


class Metadata(BaseModel):
    subject: str
    date: str | None
    message_id: str | None
    sender: Address | None
    reply_to: list[Address]
    return_path: Address | None
    to: list[Address]
    cc: list[Address]


class Analysis(BaseModel):
    parse_status: Literal["completed", "partial"]
    warnings: list[str]
    sha256: str
    size: int
    metadata: Metadata
    headers: list[Header]
    hops: list[Hop]
    auth_results: list[AuthResult]
    auth_summary: list[AuthSummary]
    body_text: str
    html_source: str
    html_facts: HtmlFacts
    urls: list[UrlInfo]
    attachments: list[Attachment]
    iocs: list[Ioc]
    findings: list[Finding]


class Enrichment(BaseModel):
    ioc_id: str
    provider: ProviderName
    status: LookupStatus
    assessment: (
        Literal["malicious", "suspicious", "no_detections", "not_listed", "information"] | None
    ) = None
    summary: str
    fetched_at: str


class ScoreItem(BaseModel):
    rule_id: str
    title: str
    category: Category
    points: int  # counted toward the total, after caps
    rule_points: int  # what the rule is worth before caps
    evidence: list[str]
    description: str = ""
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    source: str = ""
    next_step: str = ""
    adjustment: str = ""  # why the counted points differ from the rule's points


# Lookups are optional and reported on their own, so they are not an analysis category.
INTEL_AREA = "Threat intelligence"


def analysis_coverage(areas: list[tuple[str, str]]) -> int | None:
    states = [state for name, state in areas if name != INTEL_AREA and state != "not_applicable"]
    return round(100 * states.count("assessed") / len(states)) if states else None


class CoverageArea(BaseModel):
    name: str
    state: Literal["assessed", "not_applicable", "missing"]
    detail: str


class Score(BaseModel):
    rule_version: str
    total: int
    verdict: VerdictCode
    confidence: Literal["low", "medium", "high"]
    items: list[ScoreItem]
    gaps: list[str]
    coverage: int | None = None  # None on assessments made before rules 2.0
    coverage_areas: list[CoverageArea] = Field(default_factory=list)
    confidence_reasons: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _report_analysis_coverage(self) -> "Score":
        """Also applies to stored assessments, without rewriting them."""
        percent = analysis_coverage([(a.name, a.state) for a in self.coverage_areas])
        if percent is not None:
            self.coverage = percent
        return self


class EnrichmentCoverage(BaseModel):
    """Distinct eligible indicators, each counted in exactly one bucket."""

    eligible: int = 0
    completed: int = 0
    failed: int = 0
    unavailable: int = 0
    pending: int = 0
    percent: int | None = None  # None when no indicator is eligible


class Override(BaseModel):
    verdict: VerdictCode
    reason: str
    analyst: str
    created_at: str


class Note(BaseModel):
    id: int
    author: str
    text: str
    created_at: str


class TimelineEvent(BaseModel):
    id: int
    at: str
    actor: str
    event: str
    detail: str


class CaseSummary(BaseModel):
    id: int
    title: str
    sender: str
    status: CaseStatus
    priority: Priority
    tags: list[str]
    score: int
    verdict: VerdictCode
    overridden: bool
    assignee: str
    category: Category_
    confidence: str | None
    coverage: int | None
    created_at: str
    updated_at: str


class RelatedCase(BaseModel):
    id: int
    title: str
    verdict: VerdictCode
    status: CaseStatus
    created_at: str
    shared: list[str]  # defanged shared indicators


class AssessmentRecord(BaseModel):
    at: str
    rule_version: str
    score: int
    verdict: VerdictCode


class CaseDetail(CaseSummary):
    filename: str
    analysis: Analysis
    assessment: Score
    override: Override | None
    enrichments: list[Enrichment]
    notes: list[Note]
    timeline: list[TimelineEvent]
    related: list[RelatedCase] = Field(default_factory=list)
    history: list[AssessmentRecord] = Field(default_factory=list)
    enrichment_coverage: EnrichmentCoverage = Field(default_factory=EnrichmentCoverage)
    checklist: list[str] = Field(default_factory=list)
    duplicate: bool = False


class CasePage(BaseModel):
    items: list[CaseSummary]
    total: int
    page: int
    page_size: int
