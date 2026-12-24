"""Static analyst playbooks. They guide a person; nothing here performs containment."""

from pydantic import BaseModel


class Step(BaseModel):
    id: str
    text: str


class Playbook(BaseModel):
    id: str
    name: str
    objective: str
    rules: list[str]  # rule IDs that suggest this playbook
    evidence: list[str]
    indicators: list[str]
    steps: list[Step]
    containment: list[str]
    escalation: list[str]
    documentation: list[str]


def _make(
    pid: str,
    name: str,
    objective: str,
    rules: str,
    evidence: list[str],
    indicators: list[str],
    steps: list[str],
    containment: list[str],
    escalation: list[str],
) -> Playbook:
    return Playbook(
        id=pid,
        name=name,
        objective=objective,
        rules=rules.split(),
        evidence=evidence,
        indicators=indicators,
        steps=[Step(id=f"{pid}:{n}", text=t) for n, t in enumerate(steps, 1)],
        containment=containment,
        escalation=escalation,
        documentation=[
            "Record what was checked, the source of each fact and what remains unknown.",
            "Record the verdict and, if it differs from the calculated one, the reason.",
        ],
    )


PLAYBOOKS: list[Playbook] = [
    _make(
        "credential",
        "Credential phishing",
        "Establish whether the message tries to collect sign-in details and who was exposed.",
        "HTM-001 HTM-002 TXT-002 URL-005 CRD-001",
        ["Original message", "Link list", "HTML source", "Proxy and identity logs"],
        ["Look-alike domain", "Password form", "Sign-in wording"],
        [
            "Confirm the original message and its hash are preserved.",
            "Compare link hosts with the claimed organisation's real domains.",
            "Search mail logs for other recipients of the same sender or link.",
            "Check proxy and DNS logs for visits to the link host.",
            "Ask recipients whether they entered any credential.",
        ],
        [
            "With approval: block the link host at the proxy or mail gateway.",
            "With evidence of entry: reset the credential and revoke sessions.",
        ],
        ["A recipient entered credentials.", "Sign-ins from unfamiliar places follow."],
    ),
    _make(
        "attachment",
        "Suspicious attachment",
        "Establish what the file is without opening it, and whether anyone did.",
        "ATT-001 ATT-002 ATT-004 ATT-005 ATT-006 ATT-007 ATT-008 ATT-010 ATT-011 ATX-001",
        ["Attachment hashes", "Static metadata", "Endpoint logs"],
        ["Executable or macro type", "Double extension", "Encrypted archive"],
        [
            "Record the SHA-256 of each attachment.",
            "Look up the hash if external lookups are permitted. Do not upload the file.",
            "Search endpoint and mail logs for the hash and file name.",
            "Ask recipients whether the file was opened.",
        ],
        ["With approval: remove the message from mailboxes and block the hash."],
        ["The file was opened.", "A provider reports the hash as malicious."],
    ),
    _make(
        "bec",
        "Business email compromise",
        "Establish whether someone is being asked to move money or data under a false identity.",
        "SND-001 SND-003 TXT-003 SND-009 BEC-001 BEC-002 BEC-003",
        ["Headers", "Reply-To and Sender", "Finance process records"],
        ["Reply-To mismatch", "Payment request", "Changed bank details"],
        [
            "Verify the request with the claimed sender on a known phone number.",
            "Check whether payment details were changed or a payment was made.",
            "Review the real sender's account for unusual sign-ins or mail rules.",
        ],
        ["With approval: hold the payment and block the reply address."],
        ["Money or data was sent.", "A real mailbox appears to be compromised."],
    ),
    _make(
        "qr",
        "QR code phishing",
        "Establish where the QR code leads and whether anyone scanned it.",
        "ATT-012",
        ["Image attachment", "Extracted QR destination"],
        ["QR code with sign-in or payment wording"],
        [
            "Record the extracted destination. Do not scan or open it.",
            "Ask recipients whether they scanned the code, and on which device.",
            "Check identity logs for mobile sign-ins after delivery.",
        ],
        ["With approval: block the destination and remove the message."],
        ["Someone scanned the code and signed in."],
    ),
    _make(
        "impersonation",
        "Sender impersonation",
        "Establish whether the sender is who the message claims.",
        "SND-004 SND-007 SND-009 SND-012 AUTH-003 IMP-001",
        ["Headers", "Authentication results", "Receiving server logs"],
        ["Display name claim", "Look-alike domain", "DMARC failure"],
        [
            "Compare the From domain with the organisation's published domains.",
            "Confirm authentication results in the receiving server's logs.",
            "Search for other messages from the same domain.",
        ],
        ["With approval: add the domain to the mail gateway block list."],
        ["An internal or partner identity is being imitated."],
    ),
    _make(
        "link",
        "Suspicious link",
        "Establish what a link is and who followed it, without visiting it.",
        "URL-001 URL-002 URL-003 URL-004 URL-007 URL-009 URL-013 LNK-001",
        ["Link list", "Proxy and DNS logs", "Reputation results"],
        ["Text and target mismatch", "IP address link", "Shortener"],
        [
            "Record the defanged link and its visible text.",
            "Run reputation and registration lookups if permitted.",
            "Check proxy and DNS logs for the host.",
        ],
        ["With approval: block the host at the proxy."],
        ["Logs show a visit followed by a download or sign-in."],
    ),
]
STEP_IDS = frozenset(s.id for p in PLAYBOOKS for s in p.steps)


def suggested(rule_ids: set[str]) -> list[str]:
    return [p.id for p in PLAYBOOKS if rule_ids & set(p.rules)]
