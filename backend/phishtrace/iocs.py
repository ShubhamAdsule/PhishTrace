"""Extract, normalize and deduplicate indicators. Recipients are not treated as indicators."""

import hashlib
import ipaddress
import re

from phishtrace.models import Attachment, Hop, Ioc, IocType, Metadata, UrlInfo
from phishtrace.textutil import clean, defang

MAX_IOCS = 500
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}")
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_HASH = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])"
)
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[\w-]{1,63}\.){1,10}[\w-]{2,63}$")


class _Collector:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], Ioc] = {}

    def add(self, kind: IocType, value: str, source: str) -> None:
        value = clean(value.strip(), 2048)
        original = value
        public = kind != "message_id"  # identifiers are correlated locally, never sent out
        if kind in ("ipv4", "ipv6"):
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                return
            value, public = str(address), address.is_global
            kind = "ipv4" if address.version == 4 else "ipv6"
        elif kind == "domain":
            value = value.lower().rstrip(".")
            if not _DOMAIN.match(value) or value.replace(".", "").isdigit():
                return
        elif kind == "email":
            local, _, domain = value.rpartition("@")
            value = f"{local}@{domain.lower()}"
        elif kind in ("md5", "sha1", "sha256"):
            value = value.lower()
        if not value:
            return
        key = (kind, value)
        if key not in self.items:
            if len(self.items) >= MAX_IOCS:
                return
            self.items[key] = Ioc(
                id=hashlib.sha256(f"{kind}:{value}".encode("utf-8", "replace")).hexdigest()[:16],
                type=kind,
                value=value,
                original=original,
                defanged=defang(value),
                sources=[],
                public=public,
            )
        sources = self.items[key].sources
        if source not in sources and len(sources) < 10:
            sources.append(source)

    def add_host(self, host: str, source: str) -> None:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            self.add("domain", host, source)
        else:
            self.add("ipv4", host, source)


def extract_iocs(
    meta: Metadata,
    hops: list[Hop],
    urls: list[UrlInfo],
    attachments: list[Attachment],
    text: str,
) -> list[Ioc]:
    out = _Collector()
    recipients = {a.address.lower() for a in meta.to + meta.cc}
    senders = [("From header", meta.sender), ("Return-Path header", meta.return_path)]
    senders += [("Reply-To header", a) for a in meta.reply_to]
    for source, address in senders:
        if address and address.address:
            out.add("email", address.address, source)
            out.add_host(address.domain, source)
    for hop in hops:
        if hop.from_ip:
            out.add("ipv4", hop.from_ip, f"Received hop {hop.order}")
    for url in urls:
        if url.scheme in ("http", "https", "ftp"):
            out.add("url", url.url, url.source)
            if url.host:
                out.add_host(url.host, url.source)
    for attachment in attachments:
        source = f"Attachment {attachment.filename}"
        out.add("sha256", attachment.sha256, source)
        out.add("md5", attachment.md5, source)
    if meta.message_id:
        out.add("message_id", meta.message_id.strip("<> "), "Message-ID header")
    for match in _EMAIL.findall(text)[:200]:
        if match.lower() not in recipients:
            out.add("email", match, "Message body")
    for match in _IPV4.findall(text)[:200]:
        out.add("ipv4", match, "Message body")
    for match in _HASH.findall(text)[:100]:
        kind: IocType = "sha256" if len(match) == 64 else "sha1" if len(match) == 40 else "md5"
        out.add(kind, match, "Message body")
    return list(out.items.values())
