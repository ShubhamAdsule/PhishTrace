"""Small helpers for handling hostile strings."""

import re
import unicodedata

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\ud800-\udfff]")
_BIDI = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
# Two-label public suffixes. A short list, not the Public Suffix List.
_SECOND_LEVEL = frozenset(
    [
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.in",
        "org.in",
        "net.in",
        "ac.in",
        "gov.in",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.za",
        "com.br",
        "com.mx",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.cn",
        "com.sg",
        "com.hk",
        "co.kr",
        "com.tr",
        "com.ar",
    ]
)


def clean(value: str, limit: int = 2000) -> str:
    """Remove control characters and surrogates; make bidi overrides visible; truncate."""
    value = _CONTROL.sub("", value)
    value = _BIDI.sub(lambda m: f"<U+{ord(m.group()):04X}>", value)
    return value[:limit]


def recover_8bit(value: str) -> str:
    """Restore raw 8-bit header bytes, which the email parser holds as lone surrogates.

    UTF-8 is tried first, then Windows-1252. Without this, clean() deletes every such character.
    """
    if not any("\udc80" <= c <= "\udcff" for c in value):
        return value
    try:
        raw = value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return value
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def has_bidi_control(value: str) -> bool:
    return bool(_BIDI.search(value))


def organizational_domain(host: str) -> str:
    labels = [label for label in host.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    keep = 3 if ".".join(labels[-2:]) in _SECOND_LEVEL else 2
    return ".".join(labels[-keep:])


def is_non_ascii_or_punycode(host: str) -> bool:
    return any(unicodedata.category(c) != "Cc" and ord(c) > 127 for c in host) or any(
        label.startswith("xn--") for label in host.split(".")
    )


def defang(value: str) -> str:
    value = re.sub(r"(?i)^http", "hxxp", value)
    value = re.sub(r"(?i)^ftp", "fxp", value)
    return value.replace(".", "[.]").replace("@", "[@]")
