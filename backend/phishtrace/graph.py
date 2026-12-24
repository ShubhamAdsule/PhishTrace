"""Evidence graph. Every node and edge comes from stored case data.

kind: observed = read from the message; enriched = returned by a provider;
inferred = derived by PhishTrace (shared indicators between cases).
"""

from typing import Literal

from pydantic import BaseModel

from phishtrace.models import CaseDetail
from phishtrace.textutil import clean, defang

MAX_NODES = 200
Kind = Literal["observed", "enriched", "inferred"]


class Node(BaseModel):
    id: str
    type: str
    label: str
    kind: Kind
    detail: list[str]
    case_id: int | None = None
    ioc_id: str | None = None


class Edge(BaseModel):
    source: str
    target: str
    label: str
    kind: Kind


class Graph(BaseModel):
    nodes: list[Node]
    edges: list[Edge]
    truncated: bool


def build(case: CaseDetail) -> Graph:
    nodes: dict[str, Node] = {}
    edges: dict[tuple[str, str, str], Edge] = {}
    truncated = False

    def node(
        key: str,
        kind_of: str,
        label: str,
        detail: list[str],
        kind: Kind = "observed",
        case_id: int | None = None,
        ioc_id: str | None = None,
    ) -> str | None:
        nonlocal truncated
        if key not in nodes:
            if len(nodes) >= MAX_NODES:
                truncated = True
                return None
            nodes[key] = Node(
                id=key,
                type=kind_of,
                label=clean(label, 120),
                detail=detail,
                kind=kind,
                case_id=case_id,
                ioc_id=ioc_id,
            )
        return key

    def edge(a: str | None, b: str | None, label: str, kind: Kind = "observed") -> None:
        if a and b and a != b:
            edges[(a, b, label)] = Edge(source=a, target=b, label=label, kind=kind)

    root = node("case", "investigation", f"Case {case.id}", [case.title], case_id=case.id)
    meta = case.analysis.metadata
    message = node("message", "message", meta.subject or "(no subject)", [meta.message_id or ""])
    edge(root, message, "examines")
    by_value = {(str(i.type), i.value): i for i in case.analysis.iocs}

    def indicator(kind_of: str, value: str) -> str | None:
        ioc = by_value.get((kind_of, value))
        if ioc is None:
            return None
        return node(f"ioc:{ioc.id}", kind_of, ioc.defanged, list(ioc.sources), ioc_id=ioc.id)

    for ioc in case.analysis.iocs:
        if ioc.type == "message_id":
            continue
        key = indicator(ioc.type, ioc.value)
        for source in ioc.sources:
            if source == "From header":
                edge(key, message, "sent")
            elif source.startswith(("Reply-To", "Return-Path")):
                edge(message, key, source.split()[0])
            elif source.startswith("Received"):
                edge(message, key, "routed via")
            elif source.startswith("Attachment "):
                continue  # linked from the attachment node below
            elif ioc.type != "domain":
                edge(message, key, "contains")
    for address in (meta.to + meta.cc)[:20]:
        key = node(
            f"rcpt:{address.address}", "recipient", defang(address.address), ["Recipient header"]
        )
        edge(message, key, "addressed to")
    for ioc in case.analysis.iocs:
        if ioc.type == "email":
            domain = ioc.value.rpartition("@")[2]
            edge(indicator("email", ioc.value), indicator("domain", domain), "at domain")
    for url in case.analysis.urls:
        target = indicator("url", url.url)
        if url.host:
            host = indicator("domain", url.host.lower()) or indicator("ipv4", url.host)
            edge(target, host, "hosted on")
    for n, attachment in enumerate(case.analysis.attachments):
        key = node(
            f"att:{n}",
            "attachment",
            attachment.filename,
            [f"{attachment.size} bytes", attachment.detected_type, *attachment.flags],
        )
        edge(message, key, "attaches")
        edge(key, indicator("sha256", attachment.sha256), "has hash")
        for link in attachment.extracted_urls:
            edge(key, indicator("url", link), "links to")
    for result in case.enrichments:
        if result.status != "completed" or f"ioc:{result.ioc_id}" not in nodes:
            continue
        key = node(
            f"ti:{result.ioc_id}:{result.provider}",
            "intelligence",
            f"{result.provider}: {(result.assessment or 'result').replace('_', ' ')}",
            [result.summary, f"Retrieved {result.fetched_at}"],
            kind="enriched",
        )
        edge(f"ioc:{result.ioc_id}", key, "reported by", "enriched")
    defanged = {i.defanged: f"ioc:{i.id}" for i in case.analysis.iocs}
    for other in case.related[:10]:
        key = node(
            f"case:{other.id}",
            "related case",
            f"Case {other.id}",
            [other.title, "Shares indicators. This alone does not show common origin."],
            kind="inferred",
            case_id=other.id,
        )
        for value in other.shared[:6]:
            if defanged.get(value) in nodes:
                edge(defanged[value], key, "also in", "inferred")
    return Graph(nodes=list(nodes.values()), edges=list(edges.values()), truncated=truncated)
