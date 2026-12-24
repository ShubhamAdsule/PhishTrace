"""Score the synthetic corpus with the production pipeline and report what it got wrong."""

import hashlib
import socket
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, NoReturn

from benchmark.corpus import Fixture, fixtures
from phishtrace import ingestion, scoring

THRESHOLDS = (scoring.SUSPICIOUS, scoring.LIKELY_PHISHING)


@contextmanager
def offline() -> Iterator[None]:
    """Fail loudly if anything in this process tries to reach the network."""

    def refuse(*_args: object, **_kwargs: object) -> NoReturn:
        raise RuntimeError("The benchmark must not use the network.")

    saved = socket.socket.connect, socket.getaddrinfo
    socket.socket.connect, socket.getaddrinfo = refuse, refuse  # type: ignore[method-assign]
    try:
        yield
    finally:
        socket.socket.connect, socket.getaddrinfo = saved  # type: ignore[method-assign]


def fingerprint(corpus: list[Fixture]) -> str:
    """Changes if any message or expected label changes."""
    digest = hashlib.sha256()
    for f in corpus:
        digest.update(f"{f.id}|{f.label}|".encode() + f.data)
    return digest.hexdigest()


def score_one(fixture: Fixture, version: str = scoring.RULE_VERSION) -> dict[str, Any]:
    analysis = ingestion.analyze_isolated(fixture.data)
    result = scoring.score(analysis, [], version)
    return {
        "id": fixture.id,
        "label": fixture.label,
        "score": result.total,
        "verdict": result.verdict,
        "confidence": result.confidence,
        "parsing": analysis.parse_status,
        "rules": {i.rule_id: i.points for i in result.items},
    }


def metrics(rows: list[dict[str, Any]], threshold: int) -> dict[str, Any]:
    """Ambiguous messages have no right answer, so they are never counted here."""
    cells: Counter[str] = Counter()
    for row in rows:
        if row["label"] == "ambiguous":
            continue
        actual, flagged = row["label"] == "phishing", row["score"] >= threshold
        cells[("t" if actual == flagged else "f") + ("p" if flagged else "n")] += 1
    tp, fp, fn, tn = (cells[k] for k in ("tp", "fp", "fn", "tn"))
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None
    return {
        "threshold": threshold,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": None if precision is None else round(precision, 3),
        "recall": None if recall is None else round(recall, 3),
        "f1": None if f1 is None else round(f1, 3),
    }


def run(version: str = scoring.RULE_VERSION, corpus: list[Fixture] | None = None) -> dict[str, Any]:
    corpus = fixtures() if corpus is None else corpus
    with offline():
        rows = [score_one(f, version) for f in corpus]
    return {
        "corpus_sha256": fingerprint(corpus),
        "rule_version": version,
        "metrics": [metrics(rows, t) for t in THRESHOLDS],
        "results": rows,
    }
