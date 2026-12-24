"""Threat intelligence lookups.

Only indicator values are sent, only to the fixed hosts below, and only when an analyst
confirms the lookup. Nothing is ever submitted for scanning: every call is a lookup.
"""

import base64
import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from http.client import HTTPException, HTTPMessage
from typing import IO, Any

from phishtrace import __version__, tls
from phishtrace.config import Settings
from phishtrace.models import Enrichment, Ioc, IocType, LookupStatus, ProviderName
from phishtrace.textutil import organizational_domain

TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 1024 * 1024
ALLOWED_HOSTS = frozenset(
    {
        "www.virustotal.com",
        "api.abuseipdb.com",
        "urlhaus-api.abuse.ch",
        "checkurl.phishtank.com",
        "rdap.verisign.com",
        "rdap.publicinterestregistry.org",
        "cloudflare-dns.com",
    }
)

SUPPORTED: dict[ProviderName, frozenset[IocType]] = {
    "virustotal": frozenset({"url", "domain", "ipv4", "ipv6", "md5", "sha1", "sha256"}),
    "abuseipdb": frozenset({"ipv4", "ipv6"}),
    "urlhaus": frozenset({"url", "domain", "ipv4", "md5", "sha256"}),
    "phishtank": frozenset({"url"}),
    "rdap": frozenset({"domain"}),
    "dns": frozenset({"domain"}),
    "asn": frozenset({"ipv4", "ipv6"}),
}
DESTINATIONS: dict[ProviderName, str] = {
    "virustotal": "www.virustotal.com",
    "abuseipdb": "api.abuseipdb.com",
    "urlhaus": "urlhaus-api.abuse.ch",
    "phishtank": "checkurl.phishtank.com",
    "rdap": "rdap.verisign.com or rdap.publicinterestregistry.org",
    "dns": "cloudflare-dns.com",
    "asn": "cloudflare-dns.com (Team Cymru IP-to-ASN records)",
}
KEYLESS: frozenset[ProviderName] = frozenset({"phishtank", "rdap", "dns", "asn"})
CACHE_SECONDS = 24 * 3600
NEW_DOMAIN_DAYS = 30
_RDAP = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
}

# (url, headers, form data) -> (HTTP status, body)
Transport = Callable[[str, Mapping[str, str], Mapping[str, str] | None], tuple[int, bytes]]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> None:
        return None


def http_transport(
    url: str, headers: Mapping[str, str], form: Mapping[str, str] | None
) -> tuple[int, bytes]:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError("Destination is not an allowed provider")
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    request = urllib.request.Request(url, data=data, headers=dict(headers))  # noqa: S310
    opener = urllib.request.build_opener(
        _NoRedirect, urllib.request.HTTPSHandler(context=tls.context())
    )
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return response.status, response.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as error:
        return error.code, b""


class _Outcome:
    def __init__(self, status: LookupStatus, summary: str, assessment: str | None = None) -> None:
        self.status, self.summary, self.assessment = status, summary, assessment


def _http_problem(status: int) -> _Outcome:
    if status in (401, 403):
        return _Outcome("failed", f"The provider rejected the API key (HTTP {status}).")
    if status in (429, 509):
        return _Outcome("rate_limited", f"Rate limit reached (HTTP {status}). Try again later.")
    return _Outcome("failed", f"The provider returned HTTP {status}.")


def _virustotal(ioc: Ioc, key: str, send: Transport) -> _Outcome:
    value = urllib.parse.quote(ioc.value, safe="")
    if ioc.type == "url":
        value = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
        collection = "urls"
    elif ioc.type == "domain":
        collection = "domains"
    elif ioc.type in ("ipv4", "ipv6"):
        collection = "ip_addresses"
    else:
        collection = "files"
    status, body = send(
        f"https://www.virustotal.com/api/v3/{collection}/{value}", {"x-apikey": key}, None
    )
    if status == 404:
        return _Outcome("unknown", "VirusTotal has no record of this indicator.")
    if status != 200:
        return _http_problem(status)
    stats = json.loads(body)["data"]["attributes"]["last_analysis_stats"]
    bad, odd = int(stats.get("malicious", 0)), int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values())
    summary = f"{bad} malicious and {odd} suspicious of {total} engines."
    if total == 0:
        return _Outcome("unknown", "VirusTotal has no engine results for this indicator.")
    assessment = "malicious" if bad >= 3 else "suspicious" if bad or odd else "no_detections"
    return _Outcome("completed", summary, assessment)


def _abuseipdb(ioc: Ioc, key: str, send: Transport) -> _Outcome:
    query = urllib.parse.urlencode({"ipAddress": ioc.value, "maxAgeInDays": 90})
    status, body = send(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        {"Key": key, "Accept": "application/json"},
        None,
    )
    if status != 200:
        return _http_problem(status)
    data = json.loads(body)["data"]
    confidence, reports = int(data["abuseConfidenceScore"]), int(data["totalReports"])
    summary = f"Abuse confidence {confidence}%, {reports} report(s) in 90 days."
    assessment = (
        "malicious" if confidence >= 75 else "suspicious" if confidence >= 25 else "no_detections"
    )
    return _Outcome("completed", summary, assessment)


def _urlhaus(ioc: Ioc, key: str, send: Transport) -> _Outcome:
    if ioc.type == "url":
        path, form = "url", {"url": ioc.value}
    elif ioc.type in ("domain", "ipv4"):
        path, form = "host", {"host": ioc.value}
    else:
        path, form = "payload", {f"{ioc.type}_hash": ioc.value}
    status, body = send(f"https://urlhaus-api.abuse.ch/v1/{path}/", {"Auth-Key": key}, form)
    if status != 200:
        return _http_problem(status)
    reply = json.loads(body)
    query = reply.get("query_status")
    if query == "no_results":
        return _Outcome("completed", "Not listed by URLhaus.", "not_listed")
    if query != "ok":
        return _Outcome("failed", f"URLhaus answered: {str(query)[:80]}")
    if path == "url":
        state = str(reply.get("url_status", "unknown"))[:40]
        return _Outcome("completed", f"Listed as a malware URL (status {state}).", "malicious")
    if path == "host":
        count = str(reply.get("url_count", "some"))[:20]
        return _Outcome("completed", f"Host has {count} malware URL(s) listed.", "suspicious")
    return _Outcome("completed", "File hash is listed as a malware payload.", "malicious")


def _phishtank(ioc: Ioc, key: str, send: Transport) -> _Outcome:
    form = {"url": ioc.value, "format": "json"}
    if key:
        form["app_key"] = key
    status, body = send(
        "https://checkurl.phishtank.com/checkurl/",
        {"User-Agent": f"phishtank/PhishTrace-{__version__}"},
        form,
    )
    if status != 200:
        return _http_problem(status)
    result = json.loads(body)["results"]

    def truthy(name: str) -> bool:
        return result.get(name) in (True, "true", "y", "yes")

    if not truthy("in_database"):
        return _Outcome("completed", "Not listed by PhishTank.", "not_listed")
    if truthy("verified") and truthy("valid"):
        return _Outcome("completed", "Verified phishing page.", "malicious")
    if truthy("verified"):
        return _Outcome("completed", "Listed, and verified as no longer valid.", "no_detections")
    return _Outcome("completed", "Reported but not yet verified.", "suspicious")


def _rdap(ioc: Ioc, _key: str, send: Transport) -> _Outcome:
    domain = organizational_domain(ioc.value)
    base = _RDAP.get(domain.rsplit(".", 1)[-1])
    if base is None:
        return _Outcome("unavailable", "RDAP lookup is supported for .com, .net and .org only.")
    status, body = send(
        base + urllib.parse.quote(domain, safe=""), {"Accept": "application/rdap+json"}, None
    )
    if status == 404:
        return _Outcome("unknown", f"The registry has no record of {domain}.")
    if status != 200:
        return _http_problem(status)
    events = json.loads(body).get("events", [])
    registered = next(
        (e.get("eventDate") for e in events if e.get("eventAction") == "registration"), None
    )
    if not registered:
        return _Outcome("unknown", "The registry record has no registration date.")
    when = datetime.fromisoformat(str(registered).replace("Z", "+00:00"))
    age = (datetime.now(UTC) - when.astimezone(UTC)).days
    summary = f"{domain} registered {when.date().isoformat()} ({age} days ago)."
    return _Outcome("completed", summary, "suspicious" if age < NEW_DOMAIN_DAYS else "information")


def _resolve(name: str, kind: str, send: Transport) -> tuple[int, list[str]]:
    query = urllib.parse.urlencode({"name": name, "type": kind})
    status, body = send(
        f"https://cloudflare-dns.com/dns-query?{query}", {"Accept": "application/dns-json"}, None
    )
    if status != 200:
        return status, []
    wanted = {"A": 1, "MX": 15, "TXT": 16, "AAAA": 28}[kind]
    answers = json.loads(body).get("Answer", [])
    return status, [str(a["data"]).strip('"')[:200] for a in answers if a.get("type") == wanted][
        :10
    ]


def _dns(ioc: Ioc, _key: str, send: Transport) -> _Outcome:
    found = []
    for kind in ("A", "AAAA", "MX"):
        status, values = _resolve(ioc.value, kind, send)
        if status != 200:
            return _http_problem(status)
        if values:
            found.append(f"{kind}: {', '.join(values[:5])}")
    if not found:
        return _Outcome("unknown", "No A, AAAA or MX records were returned.")
    return _Outcome("completed", "; ".join(found), "information")


def _asn(ioc: Ioc, _key: str, send: Transport) -> _Outcome:
    address = ipaddress.ip_address(ioc.value)
    if address.version == 4:
        name = ".".join(reversed(ioc.value.split("."))) + ".origin.asn.cymru.com"
    else:
        nibbles = address.exploded.replace(":", "")
        name = ".".join(reversed(nibbles)) + ".origin6.asn.cymru.com"
    status, values = _resolve(name, "TXT", send)
    if status != 200:
        return _http_problem(status)
    if not values:
        return _Outcome("unknown", "No routing origin is published for this address.")
    fields = [f.strip() for f in values[0].split("|")] + ["", "", ""]
    summary = (
        f"AS{fields[0]}, prefix {fields[1]}, country {fields[2] or 'unknown'} (registry data)."
    )
    return _Outcome("completed", summary, "information")


_ADAPTERS: dict[ProviderName, Callable[[Ioc, str, Transport], _Outcome]] = {
    "virustotal": _virustotal,
    "abuseipdb": _abuseipdb,
    "urlhaus": _urlhaus,
    "phishtank": _phishtank,
    "rdap": _rdap,
    "dns": _dns,
    "asn": _asn,
}


def api_key(settings: Settings, provider: ProviderName) -> str:
    secret = {
        "virustotal": settings.virustotal_api_key,
        "abuseipdb": settings.abuseipdb_api_key,
        "urlhaus": settings.urlhaus_auth_key,
        "phishtank": settings.phishtank_app_key,
    }.get(provider)
    return secret.get_secret_value().strip() if secret else ""


def is_configured(settings: Settings, provider: ProviderName) -> bool:
    # PhishTank accepts anonymous lookups at a lower rate limit.
    return provider in KEYLESS or bool(api_key(settings, provider))


def is_fresh(result: Enrichment) -> bool:
    """A recent real answer is reused instead of querying the provider again."""
    if result.status not in ("completed", "unknown"):
        return False
    age = datetime.now(UTC) - datetime.fromisoformat(result.fetched_at)
    return age.total_seconds() < CACHE_SECONDS


def lookup(
    ioc: Ioc,
    provider: ProviderName,
    settings: Settings,
    disabled: set[str],
    send: Transport = http_transport,
) -> Enrichment:
    if provider in disabled:
        outcome = _Outcome("unavailable", "This provider is turned off in Settings.")
    elif ioc.type not in SUPPORTED[provider]:
        outcome = _Outcome("unavailable", f"This provider does not look up {ioc.type} values.")
    elif not ioc.public:
        outcome = _Outcome("unavailable", "Private or reserved addresses are never sent out.")
    elif not is_configured(settings, provider):
        outcome = _Outcome("missing_credentials", "No API key is configured.")
    else:
        try:
            outcome = _ADAPTERS[provider](ioc, api_key(settings, provider), send)
        except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError) as error:
            # Never include the exception text: it can echo request details.
            problem = tls.certificate_problem(error)
            outcome = _Outcome("failed", problem or f"The lookup failed ({type(error).__name__}).")
    record: dict[str, Any] = {
        "ioc_id": ioc.id,
        "provider": provider,
        "status": outcome.status,
        "assessment": outcome.assessment,
        "summary": outcome.summary,
        "fetched_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }
    return Enrichment.model_validate(record)
