"""Case, report, indicator and settings endpoints."""

from typing import Annotated, Literal
from urllib.parse import unquote

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

from phishtrace import (
    enrichment,
    graph,
    ingestion,
    mitre,
    playbooks,
    reports,
    samples,
    scoring,
    splunk,
)
from phishtrace.cases import CaseService
from phishtrace.models import (
    CaseDetail,
    CasePage,
    CaseStatus,
    CaseSummary,
    Category_,
    Ioc,
    Priority,
    ProviderName,
    VerdictCode,
)

router = APIRouter()


def get_service(request: Request) -> CaseService:
    service: CaseService = request.app.state.cases
    return service


Service = Annotated[CaseService, Depends(get_service)]


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CaseUpdate(_Body):
    status: CaseStatus | None = None
    priority: Priority | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    assignee: str | None = Field(default=None, max_length=80)
    category: Category_ | None = None
    checklist: list[str] | None = Field(default=None, max_length=100)


class NoteCreate(_Body):
    text: str = Field(min_length=1, max_length=5000, pattern=r"\S")


class OverrideRequest(_Body):
    verdict: VerdictCode | None
    reason: str = Field(min_length=5, max_length=1000)


class EnrichRequest(_Body):
    ioc_id: str = Field(min_length=16, max_length=16, pattern=r"^[0-9a-f]+$")
    providers: list[ProviderName] = Field(min_length=1, max_length=7)
    # The analyst has seen what will be sent and to whom.
    confirm: Literal[True]
    force: bool = False


class BulkEnrichRequest(_Body):
    ioc_ids: list[str] = Field(min_length=1, max_length=10)
    providers: list[ProviderName] = Field(min_length=1, max_length=7)
    confirm: Literal[True]
    force: bool = False


class DeleteRequest(_Body):
    reason: str = Field(min_length=5, max_length=500)
    confirm: Literal[True]


class Retention(_Body):
    days: int = Field(ge=0, le=3650)


class Confirm(_Body):
    confirm: Literal[True]


class Preferences(_Body):
    analyst_name: str = Field(max_length=80)
    disabled_providers: list[ProviderName]


class Provider(BaseModel):
    name: ProviderName
    configured: bool
    enabled: bool
    destination: str
    types: list[str]


class SettingsView(BaseModel):
    analyst_name: str
    providers: list[Provider]
    data_dir: str
    limits: dict[str, int]
    rule_version: str
    rule_points: dict[str, int]
    category_caps: dict[str, int]
    retention_days: int
    splunk_configured: bool
    splunk_endpoint: str


class CaseInsights(BaseModel):
    techniques: list[mitre.Technique]
    suggested_playbooks: list[str]
    playbooks: list[playbooks.Playbook]
    splunk_preview: dict[str, object]


class Sample(BaseModel):
    name: str
    title: str


class IocCase(BaseModel):
    id: int
    title: str
    verdict: VerdictCode


class IocRow(BaseModel):
    id: str
    type: str
    value: str
    defanged: str
    public: bool
    count: int
    first_seen: str
    last_seen: str
    originals: list[str]
    sources: list[str]
    cases: list[IocCase]
    enrichments: list[dict[str, str | None]]


class IocPage(BaseModel):
    items: list[IocRow]
    total: int
    page: int
    page_size: int


Day = Annotated[str | None, Query(pattern=r"^\d{4}-\d{2}-\d{2}$")]


@router.post("/cases", tags=["cases"])
async def upload_case(
    request: Request, service: Service, x_filename: Annotated[str, Header()] = "message.eml"
) -> CaseDetail:
    """Upload one .eml or .msg file, or pasted source, as the raw request body.

    X-Filename is percent-encoded.
    """
    data = await request.body()
    return await run_in_threadpool(service.create, data, unquote(x_filename[:1000]))


@router.get("/samples", tags=["cases"])
def list_samples() -> list[Sample]:
    return [Sample(name=name, title=title) for name, (title, _) in samples.SAMPLES.items()]


@router.post("/samples/{name}", tags=["cases"])
def load_sample(name: str, service: Service) -> CaseDetail:
    if name not in samples.SAMPLES:
        raise HTTPException(404, "Unknown sample.")
    return service.create(samples.build(name), f"sample-{name}.eml")


@router.get("/cases", tags=["cases"])
def list_cases(
    service: Service,
    q: str = "",
    status: CaseStatus | Literal["open"] | None = None,
    verdict: VerdictCode | None = None,
    priority: Priority | None = None,
    category: Category_ | None = None,
    assignee: Annotated[str | None, Query(max_length=80)] = None,
    created_from: Day = None,
    created_to: Day = None,
    sort: Literal["created", "updated", "score", "title", "status", "priority"] = "created",
    order: Literal["asc", "desc"] = "desc",
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
) -> CasePage:
    return service.search(
        q[:200], status, verdict, priority, category, assignee, created_from, created_to,
        sort, order == "desc", page, page_size,
    )  # fmt: skip


@router.get("/stats", tags=["cases"])
def get_stats(
    service: Service, created_from: Day = None, created_to: Day = None
) -> dict[str, object]:
    return service.stats(created_from, created_to)


@router.get("/cases/{case_id}", tags=["cases"])
def get_case(case_id: int, service: Service) -> CaseDetail:
    return service.get(case_id)


@router.patch("/cases/{case_id}", tags=["cases"])
def update_case(case_id: int, change: CaseUpdate, service: Service) -> CaseDetail:
    return service.update(case_id, **change.model_dump())


@router.post("/cases/{case_id}/delete", tags=["cases"])
def delete_case(case_id: int, body: DeleteRequest, service: Service) -> dict[str, bool]:
    service.delete(case_id, body.reason)
    return {"deleted": True}


@router.post("/cases/{case_id}/reassess", tags=["cases"])
def reassess(case_id: int, _body: Confirm, service: Service) -> CaseDetail:
    return service.reassess(case_id)


@router.get("/cases/{case_id}/graph", tags=["cases"])
def case_graph(case_id: int, service: Service) -> graph.Graph:
    return graph.build(service.get(case_id))


@router.get("/cases/{case_id}/insights", tags=["cases"])
def case_insights(case_id: int, service: Service) -> CaseInsights:
    case = service.get(case_id)
    return CaseInsights(
        techniques=mitre.mappings(case.assessment),
        suggested_playbooks=playbooks.suggested({i.rule_id for i in case.assessment.items}),
        playbooks=playbooks.PLAYBOOKS,
        splunk_preview=splunk.event(case),
    )


@router.post("/cases/{case_id}/splunk", tags=["reports"])
def export_splunk(case_id: int, _body: Confirm, service: Service) -> dict[str, str]:
    return {"status": service.export_splunk(case_id)}


@router.post("/splunk/test", tags=["settings"])
def test_splunk(_body: Confirm, service: Service) -> dict[str, str]:
    """Send one marker event, with no case data, to the configured collector."""
    try:
        splunk.post(service.settings, {"event_type": "phishtrace_connection_test"})
    except splunk.SplunkError as error:
        return {"status": "failed", "summary": str(error)}
    return {"status": "delivered", "summary": "Splunk accepted a test event."}


@router.get("/retention", tags=["settings"])
def retention_due(service: Service) -> list[CaseSummary]:
    return service.expired()


@router.put("/retention", tags=["settings"])
def set_retention(body: Retention, service: Service) -> list[CaseSummary]:
    service.set_retention(body.days)
    return service.expired()


@router.get("/audit", tags=["settings"])
def audit(service: Service) -> list[dict[str, str]]:
    return service.audit_log()


@router.post("/providers/{name}/test", tags=["intelligence"])
def test_provider(name: ProviderName, _body: Confirm, service: Service) -> dict[str, str]:
    """Look up a harmless public value to check reachability and credentials."""
    _, disabled = service.preferences()
    kind, value = {
        "abuseipdb": ("ipv4", "8.8.8.8"),
        "asn": ("ipv4", "8.8.8.8"),
        "urlhaus": ("domain", "example.com"),
        "phishtank": ("url", "https://example.com/"),
    }.get(name, ("domain", "example.com"))
    probe = Ioc.model_validate(
        {"id": "0" * 16, "type": kind, "value": value, "defanged": value, "sources": []}
    )
    result = enrichment.lookup(probe, name, service.settings, disabled)
    return {"status": result.status, "summary": result.summary}


@router.post("/cases/{case_id}/notes", tags=["cases"])
def add_note(case_id: int, note: NoteCreate, service: Service) -> CaseDetail:
    return service.add_note(case_id, note.text)


@router.put("/cases/{case_id}/override", tags=["cases"])
def set_override(case_id: int, body: OverrideRequest, service: Service) -> CaseDetail:
    return service.set_override(case_id, body.verdict, body.reason)


@router.post("/cases/{case_id}/enrich", tags=["intelligence"])
def enrich(case_id: int, body: EnrichRequest, service: Service) -> CaseDetail:
    return service.enrich(case_id, body.ioc_id, body.providers, body.force)


@router.post("/cases/{case_id}/enrich-bulk", tags=["intelligence"])
def enrich_bulk(case_id: int, body: BulkEnrichRequest, service: Service) -> CaseDetail:
    return service.enrich_many(case_id, body.ioc_ids, body.providers, body.force)


@router.post("/cases/{case_id}/integrity", tags=["cases"])
def check_integrity(case_id: int, service: Service) -> dict[str, bool]:
    return {"verified": service.verify_evidence(case_id)}


@router.post("/cases/{case_id}/reports/{kind}", tags=["reports"])
def export_report(
    case_id: int,
    kind: Literal["pdf", "json", "csv"],
    service: Service,
    exact: bool = False,
) -> Response:
    ok = service.verify_evidence(case_id)
    service.record_export(case_id, f"{kind} (exact values)" if exact else kind)
    case = service.get(case_id)
    if kind == "pdf":
        content, media = reports.pdf_report(case, ok), "application/pdf"
    elif kind == "json":
        content, media = reports.json_report(case, ok, exact), "application/json"
    else:
        content, media = reports.csv_iocs(case, exact), "text/csv"
    return Response(
        content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="phishtrace-case-{case_id}.{kind}"'},
    )


@router.get("/iocs", tags=["intelligence"])
def list_iocs(
    service: Service,
    q: str = "",
    type: str | None = None,
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
) -> IocPage:
    return IocPage.model_validate(service.indicators(q[:200], type, page, page_size))


@router.get("/settings", tags=["settings"])
def get_settings(service: Service) -> SettingsView:
    name, disabled = service.preferences()
    return SettingsView(
        analyst_name=name,
        providers=[
            Provider(
                name=p,
                configured=enrichment.is_configured(service.settings, p),
                enabled=p not in disabled,
                destination=enrichment.DESTINATIONS[p],
                types=sorted(enrichment.SUPPORTED[p]),
            )
            for p in enrichment.SUPPORTED
        ],
        data_dir=str(service.storage.data_dir),
        limits={
            "Message size (MB)": ingestion.MAX_MESSAGE_BYTES // (1024 * 1024),
            "MIME nesting depth": ingestion.MAX_DEPTH,
            "MIME parts": ingestion.MAX_PARTS,
            "Header block (KB)": ingestion.MAX_HEADER_BYTES // 1024,
            "Parsing time (seconds)": int(ingestion.PARSE_TIMEOUT_SECONDS),
        },
        rule_version=scoring.RULE_VERSION,
        rule_points=scoring.POINTS,
        category_caps=dict(scoring.CATEGORY_CAPS),
        retention_days=service.retention_days(),
        splunk_configured=splunk.configured(service.settings),
        splunk_endpoint=_splunk_target(service),
    )


def _splunk_target(service: CaseService) -> str:
    try:
        return splunk.endpoint(service.settings)
    except splunk.SplunkError:
        return ""


@router.put("/settings", tags=["settings"])
def save_settings(body: Preferences, service: Service) -> SettingsView:
    service.save_preferences(body.analyst_name, body.disabled_providers)
    return get_settings(service)
