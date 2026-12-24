"""PDF and JSON investigation reports.

Every value from the email is untrusted. ReportLab paragraphs interpret markup (including
remote images), so all text goes through _p(), which escapes it. Links are never created.
"""

import csv
import io
import json
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from phishtrace import __version__, mitre, playbooks
from phishtrace.models import INTEL_AREA, CaseDetail, EnrichmentCoverage, Score
from phishtrace.textutil import clean, defang

VERDICT_LABELS = {
    "likely_phishing": "Likely phishing",
    "suspicious": "Suspicious",
    "low_risk": "Low risk",
    "no_strong_indicators": "No strong indicators found",
    "inconclusive": "Inconclusive",
    "benign": "Benign (analyst decision)",
}
_INK = colors.HexColor("#10272f")
_LINE = colors.HexColor("#c5d3d6")
_BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=9, leading=12.5, textColor=_INK)
_SMALL = ParagraphStyle("small", parent=_BODY, fontSize=7.5, leading=10, wordWrap="CJK")
_H1 = ParagraphStyle("h1", parent=_BODY, fontName="Helvetica-Bold", fontSize=18, leading=23)
_H2 = ParagraphStyle(
    "h2", parent=_BODY, fontName="Helvetica-Bold", fontSize=12, leading=16,
    spaceBefore=12, spaceAfter=5, keepWithNext=True,
)  # fmt: skip


def _safe(value: object, limit: int = 1500) -> str:
    text = clean(str(value), limit)
    # The built-in PDF fonts cover cp1252. Showing other characters as escapes also
    # exposes look-alike letters.
    text = "".join(
        c if c.encode("cp1252", "ignore") else c.encode("unicode_escape").decode() for c in text
    )
    return escape(text)


def _p(value: object, style: ParagraphStyle = _BODY, limit: int = 1500) -> Paragraph:
    return Paragraph(_safe(value, limit), style)


def _analysis_text(s: Score) -> str:
    states = [a.state for a in s.coverage_areas if a.name != INTEL_AREA]
    states = [state for state in states if state != "not_applicable"]
    if s.coverage is None or not states:
        return "Not measured (older rules)"
    return f"{s.coverage}% ({states.count('assessed')} of {len(states)} applicable categories)"


def _enrichment_text(c: EnrichmentCoverage) -> str:
    if c.percent is None:
        return "N/A (no eligible indicators)"
    return (
        f"{c.percent}% ({c.completed} of {c.eligible} eligible indicators completed, "
        f"{c.failed} failed, {c.unavailable} unavailable, {c.pending} not checked)"
    )


def _table(rows: Sequence[Sequence[object]], widths: list[float], header: bool = True) -> Table:
    cells = [[_p(c, _SMALL) for c in row] for row in rows]
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, _LINE),
        ("LEFTPADDING", (0, 0), (-1, -1), 3),
        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e6eef0")))
    table = Table(cells, colWidths=[w * mm for w in widths], repeatRows=1 if header else 0)
    table.setStyle(TableStyle(style))
    return table


def _footer(canvas: Canvas, document: SimpleDocTemplate) -> None:
    canvas.setFont("Helvetica", 7.5)
    canvas.drawString(18 * mm, 10 * mm, "PhishTrace incident report. Confidential.")
    canvas.drawRightString(192 * mm, 10 * mm, f"Page {document.page}")


def _csv_cell(value: object) -> str:
    """Neutralise spreadsheet formula injection."""
    text = clean(str(value), 2048).replace("\r", " ").replace("\n", " ")
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@", "|")) else text


def csv_iocs(case: CaseDetail, exact: bool) -> bytes:
    out = io.StringIO()
    writer = csv.writer(out, quoting=csv.QUOTE_ALL)
    writer.writerow(["case_id", "type", "value", "defanged", "public", "sources"])
    for i in case.analysis.iocs:
        writer.writerow(
            [
                case.id,
                i.type,
                _csv_cell(i.value if exact else i.defanged),
                "no" if exact else "yes",
                "yes" if i.public else "no",
                _csv_cell("; ".join(i.sources)),
            ]
        )
    return out.getvalue().encode("utf-8-sig")


_LIVE = re.compile(r"(?i)\b(?:(?:https?|ftp)://[^\s\"'<>]+|[\w.+-]+@[\w.-]+\.[a-z]{2,24})")


def _defanger(case: CaseDetail) -> Callable[[Any], Any]:
    known = sorted(
        ((i.value, i.defanged) for i in case.analysis.iocs if i.type in ("domain", "ipv4", "ipv6")),
        key=lambda pair: -len(pair[0]),
    )

    def walk(value: Any) -> Any:  # noqa: ANN401 - arbitrary JSON
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        if not isinstance(value, str):
            return value
        value = _LIVE.sub(lambda m: defang(m.group()), value)
        for raw, safe in known:
            value = value.replace(raw, safe)
        return value

    return walk


def _recommendations(case: CaseDetail) -> tuple[list[str], list[str]]:
    rules = {i.rule_id for i in case.assessment.items}
    chosen = [p for p in playbooks.PLAYBOOKS if p.id in playbooks.suggested(rules)]
    containment = list(dict.fromkeys(c for p in chosen for c in p.containment))
    escalation = list(dict.fromkeys(e for p in chosen for e in p.escalation))
    return containment, escalation


def pdf_report(case: CaseDetail, evidence_ok: bool) -> bytes:
    a, s, meta = case.analysis, case.assessment, case.analysis.metadata
    verdict = case.override.verdict if case.override else s.verdict
    generated = datetime.now(UTC).isoformat(timespec="seconds")
    story: list[Flowable] = [
        _p(f"Incident report: case {case.id}", _H1),
        _p(case.title, _BODY, 300),
        Spacer(1, 8),
        _table(
            [
                ["Verdict", VERDICT_LABELS[verdict]],
                ["Risk score", f"{s.total} of 100 (rules {s.rule_version})"],
                ["Confidence", "Set by analyst" if case.override else s.confidence.title()],
                ["Status and priority", f"{case.status.replace('_', ' ')}, {case.priority}"],
                ["Generated (UTC)", generated],
            ],
            [40, 134],
            header=False,
        ),
    ]
    top = "; ".join(i.title for i in s.items[:3]) or "no scoring rule matched"
    story += [
        _p("Executive summary", _H2),
        _p(
            f"{VERDICT_LABELS[verdict]}. Risk score {s.total} of 100, a rule total and not a "
            f"probability. Main findings: {top}."
        ),
        _p("Scope", _H2),
        _p(
            "Static analysis of one message. No attachment was opened or run, no link was "
            "visited, and delivery, clicks or compromise were not checked."
        ),
        _table(
            [
                ["Analyst", case.assignee or "Unassigned"],
                ["Category", case.category.replace("_", " ")],
                ["Analysis coverage", _analysis_text(s)],
                ["IOC enrichment coverage", _enrichment_text(case.enrichment_coverage)],
            ],
            [40, 134],
            header=False,
        ),
        _p(
            "Analysis coverage is the share of applicable analysis categories that were assessed. "
            "IOC enrichment coverage is the share of distinct public indicators of a supported "
            "type with at least one completed external lookup. Not found counts as completed. "
            "Neither figure shows that anything is safe."
        ),
    ]
    if case.override:
        story += [
            _p("Analyst override", _H2),
            _p(
                f"{case.override.analyst} on {case.override.created_at}: "
                f"{case.override.reason}. Calculated verdict was "
                f"{VERDICT_LABELS[s.verdict]}."
            ),
        ]
    story += [
        _p("Evidence", _H2),
        _table(
            [
                ["File name", case.filename],
                ["SHA-256", a.sha256],
                ["Size", f"{a.size} bytes"],
                ["Integrity at export", "Verified" if evidence_ok else "FAILED: does not match"],
                ["Parsing", a.parse_status],
            ],
            [40, 134],
            header=False,
        ),
        _p("Message", _H2),
        _table(
            [
                ["From", f"{meta.sender.name} <{meta.sender.address}>" if meta.sender else "-"],
                ["Reply-To", ", ".join(x.address for x in meta.reply_to) or "-"],
                ["Return-Path", meta.return_path.address if meta.return_path else "-"],
                ["To", ", ".join(x.address for x in meta.to[:20]) or "-"],
                ["Subject", meta.subject or "-"],
                ["Date", meta.date or "-"],
                ["Message-ID", meta.message_id or "-"],
            ],
            [40, 134],
            header=False,
        ),
        _p("Why this score", _H2),
    ]
    if s.items:
        rows: list[list[object]] = [["Points", "Rule", "Finding and evidence"]]
        for item in s.items:
            rows.append(
                [
                    f"{item.points}"
                    + (f" of {item.rule_points} (cap)" if item.points < item.rule_points else ""),
                    item.rule_id,
                    f"{item.title}. " + " | ".join(item.evidence[:3]),
                ]
            )
        story.append(_table(rows, [14, 20, 140]))
    else:
        story.append(_p("No scoring rule matched. This does not show that the message is safe."))
    story.append(_p("Gaps and limits of this analysis", _H2))
    story += [_p("- " + gap) for gap in s.gaps + a.warnings]
    story.append(_p("Authentication (reported by headers, not verified)", _H2))
    if a.auth_results:
        story.append(
            _table(
                [["Method", "Result", "Reported by", "Header"]]
                + [
                    [r.method.upper(), r.result, r.reported_by, r.source_header]
                    for r in a.auth_results
                ],
                [20, 24, 70, 60],
            )
        )
    else:
        story.append(_p("Unknown: the headers contain no SPF, DKIM or DMARC results."))
    if a.hops:
        story.append(_p("Route claimed by Received headers, oldest first", _H2))
        story.append(
            _table(
                [["#", "From", "By", "Time (UTC)"]]
                + [
                    [
                        h.order,
                        defang(f"{h.from_host or '-'} {h.from_ip or ''}"),
                        defang(h.by_host or "-"),
                        h.timestamp or "-",
                    ]
                    for h in a.hops
                ],
                [10, 70, 54, 40],
            )
        )
    if a.attachments:
        story.append(_p("Attachments", _H2))
        story.append(
            _table(
                [["Name", "Type", "Bytes", "SHA-256"]]
                + [[x.filename, x.detected_type, x.size, x.sha256] for x in a.attachments[:50]],
                [50, 28, 18, 78],
            )
        )
    if a.iocs:
        story.append(_p("Indicators (defanged)", _H2))
        story.append(
            _table(
                [["Type", "Value", "Found in"]]
                + [[i.type, i.defanged, ", ".join(i.sources[:3])] for i in a.iocs[:200]],
                [18, 110, 46],
            )
        )
        if len(a.iocs) > 200:
            story.append(_p(f"{len(a.iocs) - 200} more indicators are in the JSON report."))
    story.append(_p("Threat intelligence", _H2))
    if case.enrichments:
        values = {i.id: i.defanged for i in a.iocs}
        story.append(
            _table(
                [["Indicator", "Provider", "Status", "Result"]]
                + [
                    [values.get(e.ioc_id, e.ioc_id), e.provider, e.status, e.summary]
                    for e in case.enrichments
                ],
                [70, 24, 20, 60],
            )
        )
    else:
        story.append(_p("No lookups were run."))
    if case.notes:
        story.append(_p("Analyst notes", _H2))
        story += [_p(f"{n.created_at}  {n.author}: {n.text}", limit=5000) for n in case.notes]
    techniques = mitre.mappings(s)
    if techniques:
        story.append(_p("MITRE ATT&CK mappings (supported by message content only)", _H2))
        story.append(
            _table(
                [["ID", "Technique", "Confidence", "Why"]]
                + [
                    [t.id, f"{t.name} ({t.tactic})", t.confidence, t.justification]
                    for t in techniques
                ],
                [20, 58, 20, 76],
            )
        )
    if case.related:
        story.append(_p("Related cases (shared indicators, not proof of a shared origin)", _H2))
        story.append(
            _table(
                [["Case", "Title", "Shared"]]
                + [[r.id, r.title, ", ".join(r.shared[:5])] for r in case.related],
                [14, 70, 90],
            )
        )
    containment, escalation = _recommendations(case)
    story.append(_p("Recommended remediation (needs approval; nothing was done)", _H2))
    story += [_p("- " + c) for c in containment or ["No playbook was suggested by the findings."]]
    if escalation:
        story.append(_p("Escalate if", _H2))
        story += [_p("- " + e) for e in escalation]
    story.append(_p("Timeline (UTC)", _H2))
    story.append(
        _table(
            [["Time", "Who", "Event", "Detail"]]
            + [[e.at, e.actor, e.event.replace("_", " "), e.detail] for e in case.timeline[-150:]],
            [36, 22, 30, 86],
        )
    )

    output = io.BytesIO()
    document = SimpleDocTemplate(
        output, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=16 * mm, bottomMargin=18 * mm, title=f"PhishTrace case {case.id}",
        author="PhishTrace",
    )  # fmt: skip
    document.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return output.getvalue()


def json_report(case: CaseDetail, evidence_ok: bool, exact: bool = False) -> bytes:
    """Machine-readable export. Indicators are defanged unless exact values are requested."""
    body = case.model_dump(exclude={"duplicate"})
    if not exact:
        body["analysis"].pop("html_source", None)
        body = _defanger(case)(body)
    containment, escalation = _recommendations(case)
    payload = {
        "report_format": "phishtrace-case/2",
        "tool_version": __version__,
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "evidence_integrity_verified": evidence_ok,
        "indicators_defanged": not exact,
        "authentication_note": "SPF, DKIM and DMARC are reported by headers, not verified.",
        "mitre_attack": [t.model_dump() for t in mitre.mappings(case.assessment)],
        "recommended_containment": containment,
        "escalate_if": escalation,
        "case": body,
    }
    return json.dumps(payload, indent=2, ensure_ascii=True).encode()
