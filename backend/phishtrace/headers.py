"""Header analysis: addresses, routing hops, reported authentication and sender mismatches."""

import contextlib
import ipaddress
import re
import unicodedata
from datetime import UTC, datetime
from email.header import decode_header, make_header
from email.utils import getaddresses, parsedate_to_datetime

from phishtrace.brands import BRANDS
from phishtrace.models import Address, AuthResult, AuthSummary, Finding, Header, Hop, Metadata
from phishtrace.textutil import (
    clean,
    has_bidi_control,
    is_non_ascii_or_punycode,
    organizational_domain,
    recover_8bit,
)

_IP = re.compile(r"[\[\(](?:IPv6:)?([0-9a-fA-F:.]{3,45})[\]\)]")
_METHOD = re.compile(r"^\s*([a-z0-9-]+)\s*=\s*([a-z]+)", re.IGNORECASE)
_FAIL = {"fail", "softfail", "permerror"}


def decode_value(raw: object) -> str:
    """Decode an RFC 2047 header value. Never raises on malformed input."""
    text = recover_8bit(str(raw)[:8000])
    with contextlib.suppress(ValueError, LookupError):
        if text.isascii():
            text = str(make_header(decode_header(text)))
        else:  # raw characters beside encoded words: decode each word on its own
            joined = re.sub(r"\?=\s+=\?", "?==?", text)
            text = _ENCODED_WORD.sub(lambda m: str(make_header(decode_header(m.group()))), joined)
    return clean(" ".join(text.split()), 4000)


_ENCODED_WORD = re.compile(r"=\?[^?\s]+\?[bBqQ]\?[^?\s]*\?=")
_QUOTED_OR_COMMENT = re.compile(r'"(?:\\.|[^"\\])*"|\([^()]*\)')
_ANGLE_ADDRESS = re.compile(r'<\s*([^<>\s()\[\],;:"\\@]+@[^<>\s()\[\],;:"\\@]+)\s*>')


def recover_address(value: str) -> Address | None:
    """The single bracketed address in a header the strict parser refuses, else None.

    Addresses inside quoted names or comments are ignored, and two different ones mean no answer.
    """
    bare = _QUOTED_OR_COMMENT.sub(" ", value[:4000])
    found = {a.lower().rstrip("."): a for a in _ANGLE_ADDRESS.findall(bare)}
    if len(found) != 1:
        return None
    address = clean(next(iter(found.values())), 320)
    name = value.split("<", 1)[0].strip(' ",_')
    domain = address.rsplit("@", 1)[1].lower().strip(".")
    return Address(name=decode_value(name), address=address, domain=domain)


def parse_addresses(values: list[str]) -> list[Address]:
    found = []
    for name, address in getaddresses(values)[:100]:
        address = clean(address, 320)
        if "@" not in address or "<" in address or ">" in address:
            if not (name or address):
                continue
            found.append(Address(name=decode_value(name or address), address="", domain=""))
            continue
        domain = address.rsplit("@", 1)[1].lower().strip(".")
        found.append(Address(name=decode_value(name), address=address, domain=domain))
    return found


def _parse_date(value: str) -> datetime | None:
    try:
        parsed = parsedate_to_datetime(value.strip())
        return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)
    except (ValueError, TypeError, OverflowError, IndexError):
        return None


def parse_hops(received: list[str]) -> list[Hop]:
    """Return hops oldest first. Every value is as written by the servers and can be forged."""
    hops: list[Hop] = []
    previous: datetime | None = None
    for order, raw in enumerate(reversed(received[:50]), start=1):
        raw = raw[:2000]
        body, _, date_text = raw.rpartition(";")
        body = body or raw
        when = _parse_date(date_text) if date_text else None
        from_match = re.search(r"\bfrom\s+(\S{1,255})", body, re.IGNORECASE)
        by_match = re.search(r"\bby\s+(\S{1,255})", body, re.IGNORECASE)
        with_match = re.search(r"\bwith\s+(\S{1,40})", body, re.IGNORECASE)
        ip = None
        for candidate in _IP.findall(body.split(" by ")[0]):
            try:
                ip = str(ipaddress.ip_address(candidate))
                break
            except ValueError:
                continue
        delay = int((when - previous).total_seconds()) if when and previous else None
        warnings = []
        if not when:
            warnings.append("No readable timestamp")
        if delay is not None and delay < -300:
            warnings.append("Earlier than the previous hop by more than 5 minutes")
        if delay is not None and delay > 3600:
            warnings.append("Held for more than an hour")
        if ip and not ipaddress.ip_address(ip).is_global:
            warnings.append("Private or reserved address")
        previous = when or previous
        hops.append(
            Hop(
                order=order,
                from_host=from_match.group(1) if from_match else None,
                from_ip=ip,
                by_host=by_match.group(1) if by_match else None,
                protocol=with_match.group(1) if with_match else None,
                timestamp=when.isoformat() if when else None,
                delay_seconds=delay,
                raw=raw,
                warnings=warnings,
            )
        )
    return hops


def _strip_comments(value: str) -> str:
    for _ in range(4):
        value = re.sub(r"\([^()]*\)", " ", value)
    return value


def parse_auth(headers: list[Header]) -> list[AuthResult]:
    results: list[AuthResult] = []
    for header in headers:
        name = header.name.lower()
        value = header.value
        if name in ("authentication-results", "arc-authentication-results"):
            parts = [p.strip() for p in _strip_comments(value).split(";")]
            if name.startswith("arc-") and parts and parts[0].startswith("i="):
                parts = parts[1:]
            server = parts[0].split()[0] if parts and parts[0] else "unnamed server"
            for part in parts[1:]:
                match = _METHOD.match(part)
                if match and match.group(1).lower() in ("spf", "dkim", "dmarc"):
                    results.append(
                        AuthResult(
                            method=match.group(1).lower(),
                            result=match.group(2).lower(),
                            reported_by=server,
                            source_header=header.name,
                            detail=part[:500],
                        )
                    )
        elif name == "received-spf" and value.split():
            server_match = re.search(r"receiver=([^\s;]+)", value)
            results.append(
                AuthResult(
                    method="spf",
                    result=value.split()[0].lower().strip(";"),
                    reported_by=server_match.group(1) if server_match else "unnamed server",
                    source_header=header.name,
                    detail=value[:500],
                )
            )
    return results[:60]


def summarize_auth(results: list[AuthResult]) -> list[AuthSummary]:
    summaries = []
    for method in ("spf", "dkim", "dmarc"):
        seen = sorted({r.result for r in results if r.method == method})
        # ARC records describe earlier hops, so they do not create a conflict on their own.
        direct = {
            r.result
            for r in results
            if r.method == method and not r.source_header.lower().startswith("arc-")
        }
        status = "unknown" if not seen else "conflicting" if len(direct) > 1 else "reported"
        summaries.append(AuthSummary(method=method, status=status, results=seen))
    return summaries


_CONFUSABLES = str.maketrans("013457@$", "oleastas")


def _within_one_edit(a: str, b: str) -> bool:
    """One insertion, deletion, substitution or adjacent swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        swapped = a[i : i + 2] == b[i : i + 2][::-1] and a[i + 2 :] == b[i + 2 :]
        return a[i + 1 :] == b[i + 1 :] or swapped
    longer, shorter = (a, b) if len(a) > len(b) else (b, a)
    return longer[i + 1 :] == shorter[i:]


def lookalike_brand(domain: str) -> str | None:
    """The brand domain this one resembles, if it is not itself a brand domain."""
    org = organizational_domain(domain)
    if any(org in owned for owned in BRANDS.values()):
        return None
    label = org.split(".")[0]
    normal = label.translate(_CONFUSABLES).replace("rn", "m").replace("vv", "w")
    for owned in BRANDS.values():
        for brand_domain in owned:
            target = brand_domain.split(".")[0]
            if len(target) < 5:
                continue
            if (normal == target and label != target) or _within_one_edit(label, target):
                return brand_domain
    return None


def mixes_scripts(domain: str) -> bool:
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                continue
        scripts = {unicodedata.name(c, "?").split()[0] for c in label if c.isalpha()}
        if len(scripts) > 1 and "LATIN" in scripts:
            return True
    return False


def extended_findings(meta: Metadata, headers: list[Header], hops: list[Hop]) -> list[Finding]:
    found: list[Finding] = []
    sender = meta.sender
    if sender is None or not sender.domain:
        return found
    org = organizational_domain(sender.domain)

    def add(rule: str, title: str, category: str, *evidence: str) -> None:
        found.append(Finding(rule_id=rule, title=title, category=category, evidence=list(evidence)))

    similar = lookalike_brand(sender.domain)
    if similar:
        add(
            "SND-009",
            "Sender domain resembles a known brand domain",
            "sender",
            f"{sender.domain} resembles {similar}",
        )
    if mixes_scripts(sender.domain):
        add("SND-012", "Sender domain mixes writing systems", "sender", sender.domain)
    others = parse_addresses([h.value for h in headers if h.name.lower() == "sender"][:1])
    if others and others[0].domain and organizational_domain(others[0].domain) != org:
        add(
            "SND-010",
            "Sender header differs from From",
            "sender",
            f"Sender: {others[0].address}",
            f"From: {sender.address}",
        )
    identifier = re.search(r"@([\w.-]{1,253})>?\s*$", meta.message_id or "")
    if identifier and organizational_domain(identifier.group(1)) != org:
        add(
            "SND-011",
            "Message-ID domain differs from From domain",
            "sender",
            f"Message-ID: {meta.message_id}",
        )
    signing = [
        m.group(1).lower()
        for h in headers
        if h.name.lower() == "dkim-signature"
        and (m := re.search(r"(?:^|;)\s*d\s*=\s*([^;\s]{1,253})", h.value))
    ]
    if signing and all(organizational_domain(d) != org for d in signing):
        add(
            "AUTH-005",
            "No DKIM signature is aligned with the From domain",
            "authentication",
            f"From domain: {sender.domain}",
            f"Signing domain(s): {', '.join(signing[:4])}",
        )
    sent = _parse_date(meta.date) if meta.date else None
    times = [datetime.fromisoformat(h.timestamp) for h in hops if h.timestamp]
    if sent and times and (sent - max(times)).total_seconds() > 3600:
        add("RTE-005", "Date header is in the future of the route", "routing", f"Date: {meta.date}")
    return found


def header_findings(
    meta: Metadata,
    headers: list[Header],
    hops: list[Hop],
    auth: list[AuthSummary],
    auth_results: list[AuthResult],
) -> list[Finding]:
    found: list[Finding] = []

    def add(rule: str, title: str, category: str, *evidence: str) -> None:
        found.append(Finding(rule_id=rule, title=title, category=category, evidence=list(evidence)))

    sender = meta.sender
    from_headers = [h.value for h in headers if h.name.lower() == "from"]
    if len(from_headers) > 1:
        add("SND-005", "Message has more than one From header", "sender", *from_headers[:5])
    if sender is None or not sender.address:
        add("SND-006", "No usable sender address in From", "sender", *from_headers[:1])
    else:
        org = organizational_domain(sender.domain)
        for reply in meta.reply_to:
            if reply.domain and organizational_domain(reply.domain) != org:
                add(
                    "SND-001",
                    "Reply-To domain differs from From domain",
                    "sender",
                    f"From: {sender.address}",
                    f"Reply-To: {reply.address}",
                )
                break
        path = meta.return_path
        if path and path.domain and organizational_domain(path.domain) != org:
            add(
                "SND-002",
                "Return-Path domain differs from From domain",
                "sender",
                f"From: {sender.address}",
                f"Return-Path: {path.address}",
            )
        shown = re.findall(r"[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63}){1,5})", sender.name)
        if any(organizational_domain(d) != org for d in shown):
            add(
                "SND-003",
                "Display name shows a different email address",
                "sender",
                f"Display name: {sender.name}",
                f"Actual address: {sender.address}",
            )
        lowered = sender.name.lower().replace(" ", "")
        for brand, domains in BRANDS.items():
            if brand in lowered and org not in domains:
                add(
                    "SND-004",
                    f"Display name mentions {brand} but the address is elsewhere",
                    "sender",
                    f"Display name: {sender.name}",
                    f"Address: {sender.address}",
                )
                break
        if is_non_ascii_or_punycode(sender.domain):
            add(
                "SND-007",
                "Sender domain uses non-ASCII or punycode characters",
                "sender",
                sender.address,
            )
    if any(has_bidi_control(h.value) or "<U+202" in h.value for h in headers[:100]):
        add("SND-008", "Headers contain text-direction override characters", "sender")

    for summary in auth:
        method = summary.method.upper()
        evidence = [
            f"{r.source_header} from {r.reported_by}: {r.detail}"
            for r in auth_results
            if r.method == summary.method
        ][:4]
        if summary.status == "conflicting":
            add(
                "AUTH-004",
                f"Headers report conflicting {method} results",
                "authentication",
                *evidence,
            )
        if _FAIL.intersection(summary.results):
            rule = {"spf": "AUTH-001", "dkim": "AUTH-002", "dmarc": "AUTH-003"}[summary.method]
            add(rule, f"{method} failure reported by header", "authentication", *evidence)

    negative = [h for h in hops if h.delay_seconds is not None and h.delay_seconds < -300]
    if negative:
        add("RTE-001", "Received timestamps run backwards", "routing", negative[0].raw)
    if not hops:
        add("RTE-002", "No Received headers, so the route cannot be traced", "routing")
    sent = _parse_date(meta.date) if meta.date else None
    first = next((h.timestamp for h in hops if h.timestamp), None)
    if sent and first:
        gap = abs((datetime.fromisoformat(first) - sent).total_seconds())
        if gap > 86400:
            add(
                "RTE-003",
                "Date header differs from the first server by over a day",
                "routing",
                f"Date: {meta.date}",
                f"First hop: {first}",
            )
    if not meta.message_id:
        add("RTE-004", "Message-ID header is missing", "routing")
    return found
