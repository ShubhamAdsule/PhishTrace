import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import zipfile
from email import message_from_bytes
from pathlib import Path

import pytest

from benchmark.corpus import fixtures
from benchmark.run import fingerprint, metrics, offline, run

BACKEND = Path(__file__).resolve().parents[1]
BASELINE = BACKEND / "benchmark" / "baseline.json"
# The corpus as first labelled and scored. It changes only if a message or label changes.
FROZEN = "0e93084687326c0c961da1318bf45a7f9b1374ea11ff0c0937912a8e29f34310"
RESERVED = (".test", ".example", ".invalid", ".example.com", ".example.net", ".example.org")
NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


def test_corpus_has_the_required_mix_of_distinct_messages() -> None:
    corpus = fixtures()

    labels = [f.label for f in corpus]
    assert [labels.count(x) for x in ("legitimate", "phishing", "ambiguous")] == [20, 20, 10]
    assert len({f.data for f in corpus}) == len(corpus)
    assert [f.data for f in corpus] == [f.data for f in fixtures()]


def test_corpus_uses_only_reserved_domains_and_addresses() -> None:
    for fixture in fixtures():
        message = message_from_bytes(fixture.data)
        text = " ".join(str(v) for v in message.values())
        for part in message.walk():
            payload = part.get_payload(decode=True)
            if isinstance(payload, bytes):
                text += " " + payload.decode("utf-8", "replace")
        hosts = re.findall(
            r"(?:https?://(?:[^/\s\"'<>]*@)?|@)([A-Za-z0-9.-]+\.[A-Za-z0-9-]+)", text
        )
        for host in (h.lower().rstrip(".") for h in hosts):
            if re.fullmatch(r"[\d.]+", host):
                assert any(ipaddress.ip_address(host) in n for n in NETWORKS), (fixture.id, host)
            else:
                assert f".{host}".endswith(RESERVED), (fixture.id, host)


def test_metrics_leave_out_ambiguous_messages() -> None:
    rows = [
        {"label": "phishing", "score": 70},
        {"label": "phishing", "score": 10},
        {"label": "legitimate", "score": 40},
        {"label": "legitimate", "score": 0},
        {"label": "ambiguous", "score": 99},
    ]

    found = metrics(rows, 35)

    assert [found[k] for k in ("tp", "fp", "fn", "tn")] == [1, 1, 1, 1]
    assert [found[k] for k in ("precision", "recall", "f1")] == [0.5, 0.5, 0.5]


def test_network_is_refused_during_a_run() -> None:
    with offline(), pytest.raises(RuntimeError, match="network"):
        socket.getaddrinfo("example.test", 443)


def test_results_match_the_recorded_baseline() -> None:
    """A scoring change shows up here. Review it, then: python -m benchmark --save"""
    recorded = json.loads(BASELINE.read_text(encoding="utf-8"))

    assert recorded["corpus_sha256"] == fingerprint(fixtures())
    assert run() == recorded


@pytest.mark.parametrize("platform", ["win32", "linux", "darwin"])
def test_corpus_bytes_do_not_depend_on_the_platform(
    monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    monkeypatch.setattr(sys, "platform", platform)

    assert fingerprint(fixtures()) == FROZEN


def test_archive_headers_are_fixed() -> None:
    entries = []
    for fixture in fixtures():
        for part in message_from_bytes(fixture.data).walk():
            payload = part.get_payload(decode=True)
            if isinstance(payload, bytes) and payload.startswith(b"PK"):
                entries += zipfile.ZipFile(io.BytesIO(payload)).infolist()

    assert entries
    for entry in entries:
        assert (entry.create_system, entry.external_attr) == (3, 0o600 << 16)
        assert entry.date_time == (2026, 1, 1, 0, 0, 0)


def test_a_fresh_interpreter_builds_the_same_corpus() -> None:
    code = (
        "from benchmark.corpus import fixtures; from benchmark.run import fingerprint; "
        "print(fingerprint(fixtures()))"
    )
    for seed, zone in (("1", "UTC"), ("2", "Asia/Kolkata")):
        found = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            cwd=BACKEND,
            env={**os.environ, "PYTHONHASHSEED": seed, "TZ": zone},
            capture_output=True,
            text=True,
            check=True,
        )
        assert found.stdout.strip() == FROZEN
