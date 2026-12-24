"""V2.8A parser defects found on real mail, reproduced with harmless synthetic messages."""

import pytest

from phishtrace import ingestion
from phishtrace.models import Analysis


def _analyze(sender: bytes, subject: bytes = b"Hello") -> Analysis:
    head = b"From: " + sender + b"\nTo: b@example.com\nSubject: " + subject
    return ingestion.analyze(head + b"\n\nSynthetic test message.\n")


@pytest.mark.parametrize("charset", ["utf-8", "cp1252"])
def test_raw_8bit_headers_keep_their_characters(charset: str) -> None:
    a = _analyze("Jürgen Müller <a@example.com>".encode(charset), "Überweisung".encode(charset))
    assert a.metadata.subject == "Überweisung"
    assert a.metadata.sender is not None
    assert a.metadata.sender.name == "Jürgen Müller"
    assert "Überweisung" in [h.value for h in a.headers]


def test_raw_lookalike_letters_are_not_dropped() -> None:
    a = _analyze("\u0420ay <a@example.com>".encode())
    assert a.metadata.sender is not None
    assert a.metadata.sender.name == "\u0420ay"


def test_raw_text_next_to_an_encoded_word() -> None:
    a = _analyze(b"a@example.com", "Für =?utf-8?q?Sie?=".encode())
    assert a.metadata.subject == "Für Sie"


@pytest.mark.parametrize(
    "sender",
    [
        b"Accounts team ,_<help@example.net>",
        b"Shop, <help@example.net.>, Shop, <help@example.net>",
        b"billing@example.org <help@example.net>",
    ],
)
def test_malformed_from_recovers_the_one_bracketed_address(sender: bytes) -> None:
    a = _analyze(sender)
    assert a.metadata.sender is not None
    assert a.metadata.sender.address.rstrip(".") == "help@example.net"
    assert a.metadata.sender.domain == "example.net"
    assert any("From header is malformed" in w for w in a.warnings)


@pytest.mark.parametrize(
    "sender",
    [
        b"Team, <a@example.net>, <b@example.org>",  # two candidates
        b"Team,(<a@example.net>)",  # only inside a comment
        b'"Team <a@example.net>",, ;',  # only inside a quoted name
        b"Team <>",
        b"Team <a@b@example.net>",
    ],
)
def test_ambiguous_from_is_not_guessed(sender: bytes) -> None:
    a = _analyze(sender)
    assert a.metadata.sender is None or not a.metadata.sender.address


def test_well_formed_from_has_no_warning() -> None:
    a = _analyze(b'"Doe, Jane" <jane@example.com>')
    assert a.parse_status == "completed"


def test_hostile_from_is_bounded() -> None:
    a = _analyze(b'"' * 3000 + b"<" * 3000 + b"a@" * 3000)
    assert a.metadata.sender is None or not a.metadata.sender.address
