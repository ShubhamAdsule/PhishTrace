"""Static analysis of URLs, HTML and attachments. Nothing here touches the network."""

import hashlib
import io
import ipaddress
import re
import zipfile
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

from phishtrace import documents
from phishtrace.brands import BRANDS
from phishtrace.models import ArchiveEntry, Attachment, Finding, HtmlFacts, UrlInfo
from phishtrace.textutil import (
    clean,
    defang,
    has_bidi_control,
    is_non_ascii_or_punycode,
    organizational_domain,
)

MAX_URLS = 300
_TEXT_URL = re.compile(r"(?i)\b(?:(?:https?|ftp)://|www\.)[^\s<>\"'`]{1,2000}")
_SHORTENERS = frozenset(
    [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "rebrand.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
    ]
)
_EXECUTABLE = frozenset(
    [
        "exe",
        "dll",
        "scr",
        "com",
        "pif",
        "cpl",
        "msi",
        "msp",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "hta",
        "jar",
        "lnk",
        "reg",
        "apk",
        "app",
        "sh",
    ]
)
_CONTAINER = frozenset(
    [
        "zip",
        "rar",
        "7z",
        "gz",
        "tar",
        "cab",
        "iso",
        "img",
        "vhd",
        "vhdx",
        "one",
    ]
)
_MACRO = frozenset(
    [
        "docm",
        "xlsm",
        "pptm",
        "dotm",
        "xltm",
        "xlam",
        "xll",
    ]
)
_HTMLISH = frozenset(
    [
        "html",
        "htm",
        "shtml",
        "xhtml",
        "svg",
    ]
)
_DECOY = frozenset(
    [
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "txt",
    ]
)


def extension(name: str) -> str:
    stem = name.rstrip(". ")
    return stem.rsplit(".", 1)[1].lower() if "." in stem else ""


# --- URLs -----------------------------------------------------------------


def analyze_url(url: str, source: str, link_text: str | None = None) -> UrlInfo | None:
    url = clean(url.strip(), 2048)
    if url.lower().startswith("www."):
        url = "http://" + url
    scheme = url.split(":", 1)[0].lower() if ":" in url else ""
    if scheme not in {"http", "https", "ftp", "data", "javascript", "file", "vbscript"}:
        return None
    flags: list[str] = []
    host = ""
    if scheme in {"data", "javascript", "vbscript", "file"}:
        flags.append("dangerous_scheme")
    else:
        try:
            parts = urlsplit(url.replace("\\", "/"))
            host = (parts.hostname or "").lower().rstrip(".")
            port = parts.port
        except ValueError:
            flags.append("malformed")
            port = None
            parts = None
        if parts is not None:
            if not host:
                flags.append("malformed")
            if parts.username is not None:
                flags.append("userinfo")
            if port not in (None, 80, 443, 21):
                flags.append("unusual_port")
            if "%" in parts.netloc:
                flags.append("encoded_host")
                host = unquote(host)
            if extension(parts.path) in _EXECUTABLE | _CONTAINER:
                flags.append("file_download")
    if host:
        is_ip = False
        try:
            ipaddress.ip_address(host)
            is_ip = True
        except ValueError:
            # Browsers also accept 3232235777, 0xC0A80101 and similar.
            is_ip = bool(re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host))
        if is_ip:
            flags.append("ip_host")
        else:
            org = organizational_domain(host)
            if is_non_ascii_or_punycode(host):
                flags.append("idn_host")
            if org in _SHORTENERS:
                flags.append("shortener")
            if host.count(".") >= 4:
                flags.append("many_subdomains")
            if any(b in host and org not in d for b, d in BRANDS.items()):
                flags.append("brand_in_host")
    if scheme == "http":
        flags.append("no_tls")
    if len(re.findall(r"%[0-9A-Fa-f]{2}", url)) >= 8:
        flags.append("heavy_encoding")
    if len(url) > 200:
        flags.append("very_long")
    if link_text and host:
        shown = re.search(
            r"(?i)\b(?:https?://)?((?:[a-z0-9-]{1,63}\.){1,6}[a-z]{2,24})\b", link_text[:500]
        )
        if shown and organizational_domain(shown.group(1)) != organizational_domain(host):
            flags.append("text_mismatch")
    return UrlInfo(
        url=url,
        defanged=defang(url),
        scheme=scheme,
        host=host,
        source=source,
        link_text=clean(link_text, 300) if link_text else None,
        flags=flags,
    )


def text_urls(text: str, source: str) -> list[UrlInfo]:
    found = []
    for match in _TEXT_URL.finditer(text):
        info = analyze_url(match.group().rstrip(".,;:!?)]}>"), source)
        if info:
            found.append(info)
        if len(found) >= MAX_URLS:
            break
    return found


# --- HTML -----------------------------------------------------------------


class _Inspector(HTMLParser):
    """Collects facts and link targets from HTML. It builds no DOM and renders nothing."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.facts = HtmlFacts(present=True)
        self.links: list[tuple[str, str, str | None]] = []
        self.text: list[str] = []
        self._anchor: tuple[str, list[str]] | None = None
        self._skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: (v or "") for k, v in attrs}
        facts = self.facts
        facts.event_handlers += sum(1 for k in values if k.startswith("on"))
        style = values.get("style", "").replace(" ", "").lower()
        if "display:none" in style or "visibility:hidden" in style or "font-size:0;" in style + ";":
            facts.hidden_elements += 1
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "script":
            facts.scripts += 1
        elif tag == "iframe":
            facts.iframes += 1
        elif tag == "form":
            facts.forms += 1
            self._add(values.get("action"), "HTML form action")
        elif tag == "input" and values.get("type", "").lower() == "password":
            facts.password_inputs += 1
        elif tag == "meta" and values.get("http-equiv", "").lower() == "refresh":
            facts.meta_refresh += 1
            match = re.search(r"(?i)url\s*=\s*['\"]?([^'\";]+)", values.get("content", ""))
            self._add(match.group(1) if match else None, "HTML meta refresh")
        elif tag in ("a", "area"):
            self._close_anchor()
            if values.get("href"):
                self._anchor = (values["href"], [])
        if (
            tag == "img"
            and values.get("width") in ("0", "1")
            and values.get("height") in ("0", "1")
            and re.match(r"(?i)\s*(https?:)?//", values.get("src", ""))
        ):
            facts.tracking_pixels += 1
        if len(values.get("src", "")) > 20_000 and values["src"].startswith("data:"):
            facts.encoded_blocks += 1
        if tag in ("img", "script", "iframe", "link", "video", "audio", "source", "embed"):
            target = values.get("src") or values.get("href")
            if target and re.match(r"(?i)\s*(https?:)?//", target):
                facts.remote_resources += 1
                self._add(target, f"HTML {tag} source")

    def _add(self, url: str | None, source: str, text: str | None = None) -> None:
        if url and len(self.links) < MAX_URLS:
            url = url.strip()
            self.links.append(("https:" + url if url.startswith("//") else url, source, text))

    def _close_anchor(self) -> None:
        if self._anchor:
            href, parts = self._anchor
            self._anchor = None
            self._add(href, "HTML link", " ".join("".join(parts).split()) or None)

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a":
            self._close_anchor()

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self.text.append(data)
        if self._anchor and sum(map(len, self._anchor[1])) < 500:
            self._anchor[1].append(data)

    def finish(self) -> None:
        self.close()
        self._close_anchor()


def inspect_html(source: str) -> tuple[HtmlFacts, list[UrlInfo], str, bool]:
    """Return facts, links, visible text and whether parsing completed."""
    parser = _Inspector()
    complete = True
    try:
        parser.feed(source)
        parser.finish()
    except (ValueError, AssertionError):
        complete = False
    urls = [u for u in (analyze_url(*link) for link in parser.links) if u]
    text = " ".join(" ".join(parser.text).split())
    return parser.facts, urls, clean(text, 200_000), complete


# --- Attachments ----------------------------------------------------------

_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "windows-executable"),
    (b"\x7fELF", "elf-executable"),
    (b"%PDF", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"Rar!", "rar"),
    (b"7z\xbc\xaf", "7z"),
    (b"\x1f\x8b", "gzip"),
    (b"\xd0\xcf\x11\xe0", "ole-compound"),
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
    (b"{\\rtf", "rtf"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "windows-shortcut"),
)


def detect_type(data: bytes) -> str:
    for magic, label in _MAGIC:
        if data.startswith(magic):
            return label
    head = data[:2048].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script")) or b"<html" in head:
        return "html"
    if head.startswith(b"<svg") or b"<svg" in head[:500]:
        return "svg"
    return "unrecognized"


def analyze_attachment(filename: str, declared: str, data: bytes) -> Attachment:
    detected = detect_type(data)
    ext = extension(filename)
    flags: list[str] = []
    entries: list[ArchiveEntry] = []
    if (
        detected in ("windows-executable", "elf-executable", "windows-shortcut")
        or ext in _EXECUTABLE
    ):
        flags.append("executable")
    if ext in _MACRO:
        flags.append("macro_enabled")
    if ext in _CONTAINER or detected in ("rar", "7z", "gzip"):
        flags.append("container")
    if detected in ("html", "svg") or ext in _HTMLISH:
        flags.append("html_content")
    pieces = filename.lower().rstrip(". ").split(".")
    if len(pieces) > 2 and pieces[-2].strip() in _DECOY and ext in _EXECUTABLE | _HTMLISH:
        flags.append("double_extension")
    if has_bidi_control(filename) or "<U+202" in filename:
        flags.append("bidi_filename")
    expected = {
        "pdf": "pdf",
        "png": "png",
        "jpg": "jpeg",
        "jpeg": "jpeg",
        "gif": "gif",
        "docx": "zip",
        "xlsx": "zip",
        "pptx": "zip",
    }
    if ext in expected and detected != expected[ext]:
        flags.append("type_mismatch")

    if detected == "zip":
        try:
            # Reads the central directory only. No member is ever decompressed.
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                members = archive.infolist()
            if any(m.filename.lower().endswith("vbaproject.bin") for m in members):
                flags.append("macro_enabled")
            for member in members[:100]:
                entries.append(
                    ArchiveEntry(
                        name=clean(member.filename, 255),
                        size=member.file_size,
                        encrypted=bool(member.flag_bits & 0x1),
                        risky=extension(member.filename) in _EXECUTABLE | _HTMLISH | _MACRO,
                    )
                )
            if any(e.encrypted for e in entries):
                flags.append("encrypted_archive")
            if ext not in ("docx", "xlsx", "pptx", "docm", "xlsm", "pptm"):
                flags.append("container")
                if any(e.risky for e in entries):
                    flags.append("risky_archive_member")
        except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
            flags.append("unreadable_archive")

    extracted = documents.extract(detected, ext, data)
    flags += extracted.flags
    notes = extracted.notes
    if any(e.encrypted for e in entries):
        notes.append("Encrypted archive members were not inspected")

    return Attachment(
        metadata=extracted.metadata,
        extracted_urls=extracted.urls,
        notes=notes,
        filename=clean(filename, 255),
        declared_type=clean(declared, 100),
        detected_type=detected,
        size=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        flags=sorted(set(flags)),
        archive_entries=entries,
    )


# --- Findings -------------------------------------------------------------

_URL_RULES = {
    "text_mismatch": ("URL-001", "Link text shows a different domain from the link target"),
    "ip_host": ("URL-002", "Link points to a raw IP address"),
    "userinfo": ("URL-003", "Link hides its real host behind user information (@)"),
    "idn_host": ("URL-004", "Link host uses non-ASCII or punycode characters"),
    "brand_in_host": ("URL-005", "Link host contains a brand name on an unrelated domain"),
    "dangerous_scheme": ("URL-006", "Link uses a script, data or file scheme"),
    "shortener": ("URL-007", "Link uses a URL shortener"),
    "file_download": ("URL-008", "Link points at a program or archive file"),
    "encoded_host": ("URL-009", "Link host is percent-encoded"),
    "unusual_port": ("URL-010", "Link uses an unusual port"),
    "many_subdomains": ("URL-011", "Link host has many subdomains"),
    "no_tls": ("URL-012", "Link does not use HTTPS"),
    "heavy_encoding": ("URL-013", "Link is heavily percent-encoded"),
}
_ATTACHMENT_RULES = {
    "executable": ("ATT-001", "Attachment is a program or script"),
    "double_extension": ("ATT-002", "Attachment has a misleading double extension"),
    "bidi_filename": ("ATT-003", "Attachment name uses direction override characters"),
    "macro_enabled": ("ATT-004", "Attachment can contain macros"),
    "html_content": ("ATT-005", "Attachment is HTML or SVG, which can run script when opened"),
    "risky_archive_member": ("ATT-006", "Archive contains a program, script or web page"),
    "encrypted_archive": ("ATT-007", "Archive is password protected and cannot be inspected"),
    "type_mismatch": ("ATT-008", "Attachment content does not match its extension"),
    "container": ("ATT-009", "Attachment is an archive or disk image"),
    "pdf_active_content": ("ATT-010", "PDF declares script, launch or automatic actions"),
    "external_relationship": ("ATT-011", "Office document references external content"),
    "qr_link": ("ATT-012", "Image contains a QR code that leads to a link"),
    "encrypted_pdf": ("ATT-013", "PDF is encrypted and was not inspected"),
}
_PRESSURE = (
    "urgent",
    "immediately",
    "within 24 hours",
    "account will be suspended",
    "account has been suspended",
    "account will be closed",
    "unusual activity",
    "final notice",
    "action required",
)
_CREDENTIAL = (
    "verify your account",
    "verify your identity",
    "confirm your password",
    "update your password",
    "reset your password",
    "sign in to",
    "log in to",
    "validate your mailbox",
)
_PAYMENT = ("gift card", "wire transfer", "bank details", "bitcoin", "overdue invoice")


def content_findings(
    urls: list[UrlInfo], facts: HtmlFacts, attachments: list[Attachment], text: str
) -> list[Finding]:
    found: list[Finding] = []
    for flag, (rule, title) in _URL_RULES.items():
        hits = [u for u in urls if flag in u.flags]
        if hits:
            evidence = [
                u.defanged + (f"  (shown as: {u.link_text})" if flag == "text_mismatch" else "")
                for u in hits[:5]
            ]
            found.append(Finding(rule_id=rule, title=title, category="url", evidence=evidence))
    for count, rule, title in (
        (facts.password_inputs, "HTM-001", "HTML asks for a password"),
        (facts.forms, "HTM-002", "HTML contains a form"),
        (facts.scripts + facts.event_handlers, "HTM-003", "HTML contains script"),
        (facts.meta_refresh, "HTM-004", "HTML redirects automatically"),
        (facts.iframes, "HTM-005", "HTML embeds a frame"),
        (facts.hidden_elements, "HTM-006", "HTML hides content from the reader"),
        (facts.encoded_blocks, "HTM-007", "HTML embeds a large encoded block"),
        (facts.tracking_pixels, "HTM-008", "HTML contains a likely tracking pixel"),
    ):
        if count:
            found.append(
                Finding(rule_id=rule, title=title, category="html", evidence=[f"Count: {count}"])
            )
    for flag, (rule, title) in _ATTACHMENT_RULES.items():
        hits_a = [a for a in attachments if flag in a.flags]
        if hits_a:
            evidence = [f"{a.filename}  sha256 {a.sha256}" for a in hits_a[:5]]
            found.append(
                Finding(rule_id=rule, title=title, category="attachment", evidence=evidence)
            )
    lowered = " ".join(text.lower().split())
    for phrases, rule, title in (
        (_PRESSURE, "TXT-001", "Wording applies time pressure"),
        (_CREDENTIAL, "TXT-002", "Wording asks the reader to sign in or verify credentials"),
        (_PAYMENT, "TXT-003", "Wording concerns payments or money"),
    ):
        matched = [p for p in phrases if p in lowered]
        if matched:
            found.append(
                Finding(
                    rule_id=rule,
                    title=title,
                    category="content",
                    evidence=[f"Phrase: {p}" for p in matched[:5]],
                )
            )
    return found
