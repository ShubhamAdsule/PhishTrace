"""Optional, explicit export of a case summary to a Splunk HTTP Event Collector.

The destination and token come only from the server's environment. TLS verification
cannot be turned off and redirects are not followed.
"""

import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from http.client import HTTPException

from phishtrace import mitre, tls
from phishtrace.config import Settings
from phishtrace.enrichment import _NoRedirect
from phishtrace.models import CaseDetail

TIMEOUT_SECONDS = 10
# Mail addresses and message IDs are personal identifiers and are left out.
_EXPORTED_TYPES = ("domain", "url", "ipv4", "ipv6", "sha256")

Send = Callable[[str, Mapping[str, str], bytes, str | None], tuple[int, bytes]]


class SplunkError(RuntimeError):
    pass


def endpoint(settings: Settings) -> str:
    url = (settings.splunk_hec_url or "").strip()
    if not url:
        raise SplunkError("Splunk is not configured.")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc or parts.query:
        raise SplunkError("PHISHTRACE_SPLUNK_HEC_URL must be a plain https:// URL.")
    path = parts.path.rstrip("/") or "/services/collector/event"
    return f"https://{parts.netloc}{path}"


def configured(settings: Settings) -> bool:
    return bool(settings.splunk_hec_url and settings.splunk_hec_token)


def _send(
    url: str, headers: Mapping[str, str], body: bytes, ca_file: str | None
) -> tuple[int, bytes]:
    opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.HTTPSHandler(context=tls.context(ca_file))
    )
    request = urllib.request.Request(url, data=body, headers=dict(headers))  # noqa: S310
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return response.status, response.read(4096)
    except urllib.error.HTTPError as error:
        return error.code, b""


def event(case: CaseDetail) -> dict[str, object]:
    verdict = case.override.verdict if case.override else case.assessment.verdict
    return {
        "event_type": "phishtrace_case",
        "case_id": case.id,
        "created_at": case.created_at,
        "updated_at": case.updated_at,
        "status": case.status,
        "priority": case.priority,
        "category": case.category,
        "verdict": verdict,
        "analyst_override": case.override is not None,
        "risk_score": case.assessment.total,
        "rule_version": case.assessment.rule_version,
        "confidence": case.assessment.confidence,
        "coverage": case.assessment.coverage,
        "rules": [i.rule_id for i in case.assessment.items],
        "techniques": [t.id for t in mitre.mappings(case.assessment)],
        "indicators": [
            {"type": i.type, "value": i.defanged}
            for i in case.analysis.iocs
            if i.public and i.type in _EXPORTED_TYPES
        ][:50],
    }


def digest(payload: dict[str, object]) -> str:
    stable = {k: v for k, v in payload.items() if k != "updated_at"}
    return hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()


def post(settings: Settings, payload: Mapping[str, object], send: Send = _send) -> None:
    token = settings.splunk_hec_token
    if token is None or not token.get_secret_value().strip():
        raise SplunkError("Splunk is not configured.")
    envelope: dict[str, object] = {"event": payload, "sourcetype": settings.splunk_sourcetype}
    if settings.splunk_index:
        envelope["index"] = settings.splunk_index
    try:
        status, body = send(
            endpoint(settings),
            {
                "Authorization": f"Splunk {token.get_secret_value().strip()}",
                "Content-Type": "application/json",
            },
            json.dumps(envelope).encode(),
            settings.splunk_ca_file,
        )
    except (OSError, HTTPException, ValueError) as error:
        problem = tls.certificate_problem(error)
        raise SplunkError(
            problem or f"Splunk could not be reached ({type(error).__name__})."
        ) from error
    if status != 200:
        raise SplunkError(f"Splunk returned HTTP {status}.")
    try:
        code = json.loads(body).get("code")
    except (ValueError, AttributeError) as error:
        raise SplunkError("Splunk sent an unreadable reply.") from error
    if code != 0:
        raise SplunkError(f"Splunk rejected the event (code {str(code)[:20]}).")
