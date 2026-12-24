"""Static, bounded extraction from PDFs, Office files and images. Nothing is rendered or run."""

import io
import re
import zipfile
import zlib

import zxingcpp
from PIL import Image

from phishtrace.textutil import clean

MAX_INFLATE = 4 * 1024 * 1024  # total decompressed bytes per attachment
MAX_MEMBER = 1024 * 1024
MAX_STREAMS = 100
MAX_PIXELS = 16_000_000
MAX_LINKS = 50
_URL = re.compile(rb"(?i)\bhttps?://[^\s<>()\"'\\\]\[{}]{3,2000}")
_PDF_URI = re.compile(rb"/URI\s*\(((?:\\.|[^\\)]){1,2000})\)")
_PDF_ACTIVE = (rb"/JavaScript", rb"/JS", rb"/OpenAction", rb"/Launch", rb"/AA", rb"/EmbeddedFile")


class Extracted:
    def __init__(self) -> None:
        self.metadata: dict[str, str] = {}
        self.urls: list[str] = []
        self.flags: list[str] = []
        self.notes: list[str] = []

    def add_url(self, raw: bytes | str) -> None:
        text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw
        text = clean(text.strip(), 2048)
        if text and text not in self.urls and len(self.urls) < MAX_LINKS:
            self.urls.append(text)


def _inflate(data: bytes, limit: int) -> bytes:
    try:
        return zlib.decompressobj().decompress(data, limit)
    except zlib.error:
        return b""


def pdf(data: bytes, out: Extracted) -> None:
    chunks = [data]
    budget = MAX_INFLATE
    position = 0
    for _ in range(MAX_STREAMS):
        start = data.find(b"stream", position)
        if start < 0 or budget <= 0:
            break
        begin = start + 6
        begin += 2 if data[begin : begin + 2] == b"\r\n" else 1
        end = data.find(b"endstream", begin)
        if end < 0:
            break
        position = end + 9
        if b"FlateDecode" in data[max(0, start - 300) : start]:
            inflated = _inflate(data[begin:end], min(budget, MAX_MEMBER))
            budget -= len(inflated)
            chunks.append(inflated)
    everything = b"\n".join(chunks)
    if b"/Encrypt" in data:
        out.flags.append("encrypted_pdf")
        out.notes.append("Encrypted PDF content was not inspected")
    active = [n.decode() for n in _PDF_ACTIVE if re.search(n + rb"(?![A-Za-z])", everything)]
    if active:
        out.flags.append("pdf_active_content")
        out.metadata["Active content markers"] = ", ".join(active)
    pages = len(re.findall(rb"/Type\s*/Page(?![a-zA-Z])", everything))
    out.metadata["Pages (approximate)"] = str(pages)
    for key in (b"Title", b"Author", b"Creator", b"Producer"):
        found = re.search(rb"/" + key + rb"\s*\(((?:\\.|[^\\)]){0,300})\)", everything)
        if found:
            out.metadata[key.decode()] = clean(found.group(1).decode("latin-1"), 200)
    for match in _PDF_URI.finditer(everything):
        out.add_url(match.group(1))
    for match in _URL.finditer(everything):
        # XMP namespace identifiers are not destinations.
        if not re.search(rb"(w3\.org|ns\.adobe\.com|purl\.org)", match.group()):
            out.add_url(match.group())


def office(data: bytes, out: Extracted) -> None:
    """Read relationship and property parts of an OOXML file. No XML parser, so no XXE."""
    budget = MAX_INFLATE
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for member in archive.infolist()[:500]:
            name = member.filename.lower()
            wanted = name.endswith(".rels") or name in ("docprops/core.xml", "docprops/app.xml")
            if not wanted or member.flag_bits & 0x1 or budget <= 0:
                continue
            with archive.open(member) as handle:
                content = handle.read(min(budget, MAX_MEMBER))  # bounded read
            budget -= len(content)
            if name.endswith(".rels"):
                for tag in re.findall(rb"<Relationship\b[^>]{0,3000}>", content):
                    target = re.search(rb'Target="([^"]{1,2048})"', tag)
                    if target and b'TargetMode="External"' in tag:
                        value = target.group(1).replace(b"&amp;", b"&")
                        out.add_url(value)
                        if not re.search(rb"/(hyperlink)\"", tag):
                            out.flags.append("external_relationship")
            else:
                for key in (b"creator", b"lastModifiedBy", b"title", b"Application", b"Company"):
                    found = re.search(rb"<(?:\w+:)?" + key + rb"[^>]*>([^<]{1,300})<", content)
                    if found:
                        out.metadata[key.decode()] = clean(
                            found.group(1).decode("utf-8", "replace")
                        )


def qr_codes(data: bytes, out: Extracted) -> None:
    try:
        with Image.open(io.BytesIO(data), formats=("PNG", "JPEG", "GIF", "BMP")) as image:
            width, height = image.size  # header only; checked before decoding pixels
            out.metadata["Dimensions"] = f"{width} x {height}"
            if width * height > MAX_PIXELS:
                out.notes.append("Image exceeds the pixel limit; QR codes were not searched")
                return
            results = zxingcpp.read_barcodes(image.convert("L"))
    except (OSError, ValueError, SyntaxError, Image.DecompressionBombError):
        out.notes.append("Image could not be decoded")
        return
    for result in results[:10]:
        text = result.text.strip()
        if re.match(r"(?i)(https?://|www\.)", text):
            out.add_url(text)
            out.flags.append("qr_link")
        elif text:
            out.metadata["QR code text"] = clean(text, 300)


def extract(detected: str, extension: str, data: bytes) -> Extracted:
    out = Extracted()
    try:
        if detected == "pdf":
            pdf(data, out)
        elif detected == "zip" and extension[:3] in ("doc", "xls", "ppt", "dot", "xlt", "xla"):
            office(data, out)
        elif detected in ("png", "jpeg", "gif") or data.startswith(b"BM"):
            qr_codes(data, out)
        elif detected in ("rar", "7z", "gzip"):
            out.notes.append(f"{detected} archives are identified but not listed")
        elif detected == "ole-compound":
            out.notes.append("Legacy Office or OLE content was not inspected")
    except Exception as error:  # one malformed attachment must not lose the whole message
        out.notes.append(f"Inspection failed ({type(error).__name__})")
    out.flags = sorted(set(out.flags))
    return out
