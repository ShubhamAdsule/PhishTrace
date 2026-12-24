"""Bounded MIME parsing and the end-to-end static analysis of one message."""

import email
import hashlib
import multiprocessing
from email.message import Message
from email.policy import compat32
from multiprocessing.connection import Connection
from typing import cast

from phishtrace import content, detection, headers, iocs, msg
from phishtrace.models import Analysis, Attachment, Header, HtmlFacts, Metadata, UrlInfo
from phishtrace.textutil import clean, recover_8bit

MAX_MESSAGE_BYTES = 25 * 1024 * 1024
MAX_HEADER_BYTES = 256 * 1024
MAX_DEPTH = 10
MAX_PARTS = 200
MAX_HEADERS = 500
MAX_BODY_CHARS = 200_000
PARSE_TIMEOUT_SECONDS = 10.0
_KNOWN_HEADERS = ("from", "to", "subject", "date", "message-id", "received")


class RejectedMessage(ValueError):
    """The upload cannot be analyzed. The message is safe to show to the analyst."""


def _precheck(data: bytes) -> None:
    if not data:
        raise RejectedMessage("The file is empty.")
    if len(data) > MAX_MESSAGE_BYTES:
        raise RejectedMessage("The message is larger than the 25 MB limit.")
    if data.startswith(msg.MAGIC):
        return
    ends = [i for i in (data.find(b"\r\n\r\n"), data.find(b"\n\n")) if i >= 0]
    if (min(ends) if ends else len(data)) > MAX_HEADER_BYTES:
        raise RejectedMessage("The header block is larger than the 256 KB limit.")
    # The standard parser recurses into nested parts, so refuse extreme structures up front.
    if data.lower().count(b"content-type:") > 1000:
        raise RejectedMessage("The message declares more than 1000 MIME parts.")


def _decode_text(part: Message, payload: bytes) -> str:
    charset = str(part.get_content_charset() or "utf-8")
    try:
        return payload.decode(charset, errors="replace")
    except (LookupError, ValueError):
        return payload.decode("utf-8", errors="replace")


class _Walker:
    def __init__(self) -> None:
        self.parts = 0
        self.text: list[str] = []
        self.html: list[str] = []
        self.attachments: list[Attachment] = []
        self.warnings: list[str] = []

    def warn(self, message: str) -> None:
        if message not in self.warnings:
            self.warnings.append(message)

    def walk(self, part: Message, depth: int) -> None:
        self.parts += 1
        if self.parts > MAX_PARTS:
            self.warn(f"More than {MAX_PARTS} MIME parts; the rest were not analyzed.")
            return
        if depth > MAX_DEPTH:
            self.warn(f"MIME nesting is deeper than {MAX_DEPTH}; inner parts were not analyzed.")
            return
        for defect in part.defects[:3]:
            self.warn(f"Malformed MIME: {type(defect).__name__}")
        content_type = part.get_content_type()
        raw_name = part.get_filename()
        filename = headers.decode_value(raw_name) if raw_name else ""
        payload = part.get_payload()

        if content_type == "message/rfc822" and isinstance(payload, list) and payload:
            inner = cast(Message, payload[0])
            try:
                data = inner.as_bytes()
            except (UnicodeError, ValueError, KeyError):
                data = b""
                self.warn("An attached message could not be serialized for hashing.")
            self.attachments.append(
                content.analyze_attachment(filename or "attached-message.eml", content_type, data)
            )
            self.walk(inner, depth + 1)
            return
        if isinstance(payload, list):
            for child in payload:
                if self.parts > MAX_PARTS:
                    break
                self.walk(cast(Message, child), depth + 1)
            return

        decoded = part.get_payload(decode=True)
        data = decoded if isinstance(decoded, bytes) else b""
        disposition = (part.get_content_disposition() or "").lower()
        is_body = content_type in ("text/plain", "text/html") and not filename
        if is_body and disposition != "attachment":
            target = self.html if content_type == "text/html" else self.text
            target.append(_decode_text(part, data))
        elif data or filename:
            name = filename or f"unnamed-part-{self.parts}"
            self.attachments.append(content.analyze_attachment(name, content_type, data))


def _bounded(chunks: list[str], walker: _Walker) -> str:
    joined = "\n".join(chunks)
    if len(joined) > MAX_BODY_CHARS:
        walker.warn("A message body was longer than 200,000 characters and was truncated.")
    return clean(joined, MAX_BODY_CHARS)


def analyze(data: bytes) -> Analysis:
    """Analyze one message. Pure function: no network, no filesystem."""
    _precheck(data)
    original, converted = data, data.startswith(msg.MAGIC)
    if converted:
        try:
            data = msg.to_eml(data)
        except msg.UnreadableMsg as error:
            raise RejectedMessage(str(error)) from error
    try:
        message = email.message_from_bytes(data, policy=compat32)
        raw_headers = list(message.raw_items())
    except RecursionError as error:
        raise RejectedMessage("The MIME structure is nested too deeply.") from error
    if not any(name.lower() in _KNOWN_HEADERS for name, _ in raw_headers):
        raise RejectedMessage("This does not look like an email: no standard headers were found.")

    walker = _Walker()
    if converted:
        walker.warn(
            "Converted from Outlook .msg: headers and MIME structure are reconstructed, "
            "so header analysis is less reliable than with the original .eml."
        )
    header_list = [
        Header(name=clean(name, 100), value=headers.decode_value(value))
        for name, value in raw_headers[:MAX_HEADERS]
    ]
    if len(raw_headers) > MAX_HEADERS:
        walker.warn(f"Only the first {MAX_HEADERS} headers were analyzed.")

    def values(name: str) -> list[str]:
        # Raw values, so that encoded display names cannot inject extra addresses.
        return [
            " ".join(recover_8bit(str(v)).split())[:4000]
            for k, v in raw_headers
            if k.lower() == name
        ]

    def first(name: str) -> str | None:
        found = [h.value for h in header_list if h.name.lower() == name]
        return found[0] if found else None

    sender = headers.parse_addresses(values("from")[:1])
    return_path = headers.parse_addresses(values("return-path")[:1])
    if values("from") and not (sender and sender[0].address):
        recovered = headers.recover_address(values("from")[0])
        if recovered:
            sender = [recovered]
            walker.warn("The From header is malformed; the address was read from its brackets.")
    meta = Metadata(
        subject=first("subject") or "",
        date=first("date"),
        message_id=first("message-id"),
        sender=sender[0] if sender else None,
        reply_to=headers.parse_addresses(values("reply-to")),
        return_path=return_path[0] if return_path else None,
        to=headers.parse_addresses(values("to")),
        cc=headers.parse_addresses(values("cc")),
    )

    try:
        walker.walk(message, 1)
    except RecursionError as error:
        raise RejectedMessage("The MIME structure is nested too deeply.") from error
    body_text = _bounded(walker.text, walker)
    html_source = _bounded(walker.html, walker)

    facts, html_urls, visible = HtmlFacts(), list[UrlInfo](), ""
    if html_source:
        facts, html_urls, visible, complete = content.inspect_html(html_source)
        if not complete:
            walker.warn("The HTML is malformed and was only partly inspected.")

    urls: list[UrlInfo] = []
    seen: set[tuple[str, str | None]] = set()
    candidates = html_urls + content.text_urls(body_text, "Text body")
    candidates += content.text_urls(visible, "HTML visible text")
    linked = {u.url for u in html_urls}
    captions = " ".join(u.link_text for u in html_urls if u.link_text)
    for url in candidates:
        # A URL that only appears as a link's caption is not somewhere the message leads.
        if url.source == "HTML visible text" and (url.url in linked or url.url in captions):
            continue
        key = (url.url, url.link_text)
        if key not in seen and len(urls) < content.MAX_URLS:
            seen.add(key)
            urls.append(url)

    for attachment in walker.attachments:
        for link in attachment.extracted_urls:
            kind = "QR code" if "qr_link" in attachment.flags else "Attachment"
            info = content.analyze_url(link, f"{kind} {attachment.filename}"[:200])
            if info and len(urls) < content.MAX_URLS:
                urls.append(info)

    hops = headers.parse_hops(values("received"))
    auth_results = headers.parse_auth(header_list)
    auth_summary = headers.summarize_auth(auth_results)
    combined = "\n".join([meta.subject, body_text, visible])
    findings = headers.header_findings(meta, header_list, hops, auth_summary, auth_results)
    findings += headers.extended_findings(meta, header_list, hops)
    findings += content.content_findings(urls, facts, walker.attachments, combined)
    findings += detection.findings(meta, urls, walker.attachments, combined, findings)

    return Analysis(
        parse_status="partial" if walker.warnings else "completed",
        warnings=walker.warnings[:30],
        sha256=hashlib.sha256(original).hexdigest(),
        size=len(original),
        metadata=meta,
        headers=header_list,
        hops=hops,
        auth_results=auth_results,
        auth_summary=auth_summary,
        body_text=body_text,
        html_source=html_source,
        html_facts=facts,
        urls=urls,
        attachments=walker.attachments,
        iocs=iocs.extract_iocs(meta, hops, urls, walker.attachments, combined),
        findings=findings,
    )


def _worker(data: bytes, pipe: Connection) -> None:
    try:
        pipe.send(("ok", analyze(data).model_dump_json()))
    except RejectedMessage as error:
        pipe.send(("rejected", str(error)))
    except Exception as error:  # report any parser crash instead of hanging the request
        pipe.send(("rejected", f"The message could not be parsed ({type(error).__name__})."))
    finally:
        pipe.close()


def analyze_isolated(data: bytes, timeout: float = PARSE_TIMEOUT_SECONDS) -> Analysis:
    """Run analyze() in a child process so a hostile message cannot hang the server."""
    _precheck(data)
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_worker, args=(data, sender), daemon=True)
    process.start()
    sender.close()
    try:
        # Allow for interpreter start-up on top of the parsing budget.
        if not receiver.poll(timeout + 5):
            raise RejectedMessage("Parsing exceeded the time limit and was stopped.")
        try:
            status, payload = receiver.recv()
        except EOFError as error:
            raise RejectedMessage("The parser stopped unexpectedly on this message.") from error
    finally:
        if process.is_alive():
            process.join(1)
        if process.is_alive():
            process.kill()
        receiver.close()
    if status != "ok":
        raise RejectedMessage(payload)
    return Analysis.model_validate_json(payload)
