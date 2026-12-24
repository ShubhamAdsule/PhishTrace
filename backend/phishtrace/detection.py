"""Combination rules added in scoring version 3.0.

Each rule needs two or more separate pieces of evidence: one phrase or one link is not
enough. They add new rule IDs only, so assessments under earlier versions are unaffected.
Wording is matched per sentence, and sentences that deny or warn are ignored. English only.
"""

import re

from phishtrace.brands import BRANDS
from phishtrace.headers import lookalike_brand
from phishtrace.models import Attachment, Finding, Metadata, UrlInfo
from phishtrace.textutil import organizational_domain

NEW_RULES = frozenset(["CRD-001", "IMP-001", "BEC-001", "BEC-002", "BEC-003", "LNK-001", "ATX-001"])

_NEGATED = re.compile(r"\b(never|will not|won't|unchanged|not changed|no change)\b")
_CREDENTIAL = re.compile(
    r"\b(sign|log)[ -]?(in|on)\b"
    r"|\b(verify|confirm|validate|re-?validate|unlock|restore|re-?activate|update|keep|reset|enter|secure)"
    r"\b[^.!?]{0,30}\b(account|password|mailbox|identity|credentials|log-?in)\b"
    r"|\bpassword\b[^.!?]{0,20}\b(expires?|will expire|expiring)\b"
)
# Things only the reader's own organisation should ever ask about.
_OWN_ACCESS = re.compile(
    r"\byour (work|e-?mail|mailbox|network|office) (password|log-?in|credentials)\b"
    r"|\bmailbox (storage )?is (full|over)\b"
)
_CARD = re.compile(r"\b(enter(ing)?|confirm|update|verify)\b[^.!?]{0,20}\b(card|payment) details\b")
_FEE = re.compile(r"\bpay\b[^!?]{0,30}\b(fee|charge|fine|penalty)\b")
_REPLY_CREDENTIAL = re.compile(
    r"\b(reply|respond|send)\b[^.!?]{0,30}\b(your )?(username and password|password|passcode)\b"
)
_URGENT = re.compile(
    r"\b(urgent(ly)?|immediately|asap|today|right away|end of (the )?day|within \d+ hours?)\b"
)
_SECRET = re.compile(
    r"\b(confidential|between us|do not (tell|discuss|call)|don't (tell|discuss|call)"
    r"|cannot (take|answer) calls?|can't (talk|take calls?)|in a meeting)\b"
)
_ACCOUNT = r"\b(bank|beneficiary|iban|remittance|direct deposit|payee|account (details|number))\b"
_CHANGE = re.compile(
    rf"\b(new|changed|updated?|switch(ed)?|replaced?)\b[^.!?]{{0,30}}{_ACCOUNT}"
    rf"|{_ACCOUNT}[^.!?]{{0,30}}\b(has |have )?(changed|been updated|is new)\b"
)
_PAY = re.compile(r"\b(pay|payments?|invoices?|transfer|remit|deposit|pay run|send|use)\b")
_GIFT = re.compile(r"\b(buy|purchase|get|pick up|need)\b[^.!?]{0,40}\b(gift ?cards?|vouchers?)\b")
_CODES = re.compile(
    r"\b(send|email|text|share|photos?|pictures?)\b[^.!?]{0,40}\b(codes?|pins?|cards)\b"
)
_TRANSFER = re.compile(
    r"\b(wire|transfer|remit)\b[^.!?]{0,30}(\d[\d,.]{2,}|\bfunds\b|\bpayment\b|\bmoney\b)"
)
_ENABLE = re.compile(r"\benable (content|editing|macros)\b")
_ARCHIVE_PASSWORD = re.compile(r"\b(archive|zip|file|attachment) password\b|\bpassword (is|:) *\S")
_BENIGN_LINK = re.compile(r"(?i)unsubscribe|preferences|privacy")


def _sentences(text: str) -> list[str]:
    lowered = " ".join(text.lower().replace("\u2019", "'").split())
    return [s for s in re.split(r"(?<=[.!?])\s", lowered) if not _NEGATED.search(s)]


def _resembles(host: str, own: set[str]) -> str | None:
    """A recipient organisation or known brand that this domain borrows without owning."""
    org = organizational_domain(host)
    if not org or org in own or any(org in owned for owned in BRANDS.values()):
        return None
    label = org.split(".")[0]
    normal = label.translate(str.maketrans("013457", "oleast")).replace("rn", "m")
    for mine in own:
        name = mine.split(".")[0]
        # The same name under another suffix is not evidence by itself.
        if (
            len(name) >= 5
            and label != name
            and (normal == name or name in (label.split("-") + normal.split("-")))
        ):
            return mine
    for brand in BRANDS:
        if brand in label.split("-") or brand in normal.split("-") or normal == brand != label:
            return brand
    return lookalike_brand(host)


def findings(
    meta: Metadata,
    urls: list[UrlInfo],
    attachments: list[Attachment],
    text: str,
    earlier: list[Finding],
) -> list[Finding]:
    found: list[Finding] = []

    def add(rule: str, title: str, category: str, *evidence: str) -> None:
        found.append(Finding(rule_id=rule, title=title, category=category, evidence=list(evidence)))

    seen = {f.rule_id for f in earlier}
    sender = organizational_domain(meta.sender.domain) if meta.sender else ""
    own = {organizational_domain(a.domain) for a in meta.to + meta.cc if a.domain}
    sentences = _sentences(text)

    def says(pattern: re.Pattern[str]) -> str | None:
        return next((s[:160] for s in sentences if pattern.search(s)), None)

    links = [u for u in urls if u.host and not _BENIGN_LINK.search(f"{u.url} {u.link_text or ''}")]
    if meta.sender and "SND-009" not in seen and (hit := _resembles(meta.sender.domain, own)):
        add(
            "IMP-001",
            "Domain borrows the name of a brand or your organisation",
            "sender",
            f"Sender {meta.sender.domain} resembles {hit}",
        )
    else:
        for url in links:
            if "brand_in_host" not in url.flags and (hit := _resembles(url.host, own)):
                add(
                    "IMP-001",
                    "Domain borrows the name of a brand or your organisation",
                    "url",
                    f"Link {url.defanged} resembles {hit}",
                )
                break

    trusted = own | {sender} | set().union(*(d for d in BRANDS.values() if sender in d))
    asks = says(_CREDENTIAL)
    claimed = bool(seen & {"SND-004", "SND-009", "AUTH-003"}) or any(
        f.rule_id == "IMP-001" for f in found
    )
    # A message with any link back to its sender or the recipient is treated as ordinary.
    unrelated = [u for u in links if organizational_domain(u.host) not in trusted]
    external = bool(sender) and sender not in own
    reason = None
    if asks and links and len(unrelated) == len(links):
        reason = f"Every link leaves the sender's domain: {unrelated[0].defanged}"
    elif links and claimed and (asks or says(_CARD)):
        reason = "The sender's identity is doubtful and a link collects details"
    elif asks and external and says(_OWN_ACCESS):
        reason = f"An outside sender ({sender}) asks about your organisation's access"
    elif says(_REPLY_CREDENTIAL) and external:
        reason = "Asks for a password by reply"
    if reason:
        wording = asks or says(_CARD) or says(_REPLY_CREDENTIAL)
        add(
            "CRD-001",
            "Credential or card request with a doubtful destination",
            "url",
            f"Wording: {wording}",
            reason,
        )

    urgent, secret = says(_URGENT), says(_SECRET)
    if (change := says(_CHANGE)) and says(_PAY):
        add("BEC-001", "Asks for payment to new account details", "content", change)
    if (gift := says(_GIFT)) and (more := says(_CODES) or secret):
        add("BEC-002", "Asks for gift cards and their codes or secrecy", "content", gift, more)
    if (transfer := says(_TRANSFER)) and urgent and secret:
        add(
            "BEC-003",
            "Urgent money transfer with secrecy or no way to check",
            "content",
            transfer,
            urgent,
            secret,
        )

    anomaly = bool(seen & {"SND-001", "SND-009", "AUTH-003"}) or any(
        f.rule_id == "IMP-001" for f in found
    )
    disguised = seen & {"URL-001", "URL-002", "URL-003"}
    if disguised and (asks or says(_FEE) or (urgent and anomaly)):
        add(
            "LNK-001",
            "Disguised link used to obtain sign-in or force action",
            "url",
            f"With {', '.join(sorted(disguised))}",
            f"Wording: {asks or says(_FEE) or urgent}",
        )

    flags = {flag for a in attachments for flag in a.flags}
    lure = None
    if "macro_enabled" in flags:
        lure = says(_ENABLE)
    if "encrypted_archive" in flags or "container" in flags:
        lure = lure or says(_ARCHIVE_PASSWORD)
    if flags & {"executable", "html_content", "risky_archive_member", "macro_enabled"}:
        lure = lure or (asks if anomaly else None)
    if lure:
        add("ATX-001", "Message pushes the reader to open a risky file", "attachment", lure)
    return found
