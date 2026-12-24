"""Convert an Outlook .msg (OLE compound file) into RFC 5322 bytes for analysis.

The original .msg is what gets stored and hashed. The conversion is only used for analysis.
"""

import io
import re
from email.message import EmailMessage
from email.parser import HeaderParser
from email.policy import compat32
from typing import Protocol

import olefile  # type: ignore[import-untyped]

MAGIC = b"\xd0\xcf\x11\xe0"
MAX_STREAM = 25 * 1024 * 1024
MAX_ATTACHMENTS = 50


class UnreadableMsg(ValueError):
    pass


class Compound(Protocol):
    def listdir(self) -> list[list[str]]: ...
    def exists(self, path: str) -> bool: ...
    def get_size(self, path: str) -> int: ...
    def openstream(self, path: str) -> io.BytesIO: ...


def _read(ole: Compound, path: str) -> bytes | None:
    if not ole.exists(path) or ole.get_size(path) > MAX_STREAM:
        return None
    return ole.openstream(path).read(MAX_STREAM)


def _text(ole: Compound, prefix: str, tag: str) -> str:
    wide = _read(ole, f"{prefix}__substg1.0_{tag}001F")
    if wide is not None:
        return wide.decode("utf-16-le", "replace").rstrip("\0")
    narrow = _read(ole, f"{prefix}__substg1.0_{tag}001E")
    return narrow.decode("cp1252", "replace").rstrip("\0") if narrow else ""


def _one_line(value: str) -> str:
    return " ".join(value.split())[:2000]


def build(ole: Compound) -> bytes:
    message = EmailMessage()
    transport = _text(ole, "", "007D")
    if transport:
        parsed = HeaderParser(policy=compat32).parsestr(transport[:200_000])
        for name, value in parsed.raw_items():
            lower = name.lower()
            # The body is rebuilt, so the original content headers no longer describe it.
            rebuilt = lower.startswith("content-") or lower == "mime-version"
            if not rebuilt and re.fullmatch(r"[!-9;-~]{1,100}", name):
                message.set_raw(name, _one_line(str(value)))
    else:
        sender = _one_line(_text(ole, "", "0C1F"))
        for name, value in (
            ("From", sender),
            ("To", _one_line(_text(ole, "", "0E04"))),
            ("Subject", _one_line(_text(ole, "", "0037"))),
        ):
            if value:
                message.set_raw(name, value)
    if not message.keys():
        raise UnreadableMsg("No message headers or envelope fields were found in the .msg file.")
    message.set_content(_text(ole, "", "1000")[:400_000])
    html = _read(ole, "__substg1.0_10130102")
    if html:
        message.add_alternative(html.decode("utf-8", "replace")[:400_000], subtype="html")
    folders = sorted({p[0] for p in ole.listdir() if p[0].startswith("__attach_version1.0_")})
    for folder in folders[:MAX_ATTACHMENTS]:
        prefix = f"{folder}/"
        data = _read(ole, f"{prefix}__substg1.0_37010102")
        if data is None:
            continue
        name = _text(ole, prefix, "3707") or _text(ole, prefix, "3704") or "attachment.bin"
        message.add_attachment(
            data, maintype="application", subtype="octet-stream", filename=_one_line(name)
        )
    return message.as_bytes()


def to_eml(data: bytes) -> bytes:
    try:
        with olefile.OleFileIO(io.BytesIO(data)) as ole:
            return build(ole)
    except UnreadableMsg:
        raise
    except Exception as error:
        raise UnreadableMsg(f"The .msg file could not be read ({type(error).__name__}).") from error
