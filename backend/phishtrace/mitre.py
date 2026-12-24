"""MITRE ATT&CK mappings supported by observed email content.

IDs, names and tactics were checked against attack.mitre.org (v20) on 2026-12-22.
An email shows what was sent. It never shows that anyone opened, ran or submitted anything.
"""

from pydantic import BaseModel

from phishtrace.models import Score


class Technique(BaseModel):
    id: str
    name: str
    tactic: str
    confidence: str
    justification: str
    evidence: list[str]
    reference: str


# id, name, tactic, rules that support it, confidence, justification
_MAP: list[tuple[str, str, str, str, str, str]] = [
    (
        "T1566.001",
        "Phishing: Spearphishing Attachment",
        "Initial Access",
        "ATT-001 ATT-002 ATT-004 ATT-005 ATT-006 ATT-008 ATT-010 ATT-011 ATX-001",
        "medium",
        "A message carried an attachment with properties used to deliver payloads.",
    ),
    (
        "T1566.002",
        "Phishing: Spearphishing Link",
        "Initial Access",
        "URL-001 URL-002 URL-003 URL-004 URL-005 URL-006 URL-008 ATT-012 LNK-001",
        "medium",
        "A message carried a link with deceptive or payload-delivery properties.",
    ),
    (
        "T1598.002",
        "Phishing for Information: Spearphishing Attachment",
        "Reconnaissance",
        "ATT-005",
        "low",
        "An HTML attachment can present a page that collects information.",
    ),
    (
        "T1598.003",
        "Phishing for Information: Spearphishing Link",
        "Reconnaissance",
        "HTM-001 HTM-002 TXT-002 CRD-001",
        "low",
        "The message asks for sign-in details through a form or link.",
    ),
    (
        "T1684.001",
        "Social Engineering: Impersonation",
        "Stealth",
        "SND-003 SND-004 SND-009 SND-012 IMP-001",
        "medium",
        "The sender presents an identity that its address does not support.",
    ),
    (
        "T1036.007",
        "Masquerading: Double File Extension",
        "Stealth",
        "ATT-002",
        "high",
        "An attachment name hides its real extension behind a document extension.",
    ),
    (
        "T1583.001",
        "Acquire Infrastructure: Domains",
        "Resource Development",
        "SND-009",
        "low",
        "A look-alike domain may have been registered for this. Ownership is not verified.",
    ),
]


def mappings(assessment: Score) -> list[Technique]:
    found = []
    for tid, name, tactic, rules, confidence, why in _MAP:
        matched = [i for i in assessment.items if i.rule_id in rules.split()]
        if not matched:
            continue
        found.append(
            Technique(
                id=tid,
                name=name,
                tactic=tactic,
                confidence=confidence,
                justification=why,
                evidence=[f"{i.rule_id}: {e}" for i in matched for e in i.evidence[:2]][:8],
                reference=f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
            )
        )
    return found
