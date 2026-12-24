"""The real-world runner, exercised with synthetic messages only."""

import csv
import json
from pathlib import Path

import pytest

from benchmark import corpora, realworld

PLAIN = b"From: a@example.com\nTo: b@example.com\nSubject: Lunch plans\n\nSee you at noon.\n"
LURE = (
    b"From: PayPal <help@freemail.example>\nTo: b@example.com\n"
    b"Subject: Verify your account now\n\nYour account is suspended. Verify your password "
    b"within 24 hours at http://192.0.2.10/login\n"
)


def _manifest(folder: Path, rows: list[tuple[str, bytes, str]]) -> Path:
    manifest = folder / "manifest.csv"
    with manifest.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["path", "label", "source"])
        for name, data, label in rows:
            (folder / name).write_bytes(data)
            writer.writerow([name, label, "synthetic"])
    return manifest


def test_scores_offline_and_reports_no_content(tmp_path: Path) -> None:
    manifest = _manifest(
        tmp_path,
        [("one.eml", PLAIN, "legitimate"), ("two.eml", LURE, "phishing"), ("e", b"", "phishing")],
    )
    result = realworld.evaluate(manifest)
    summary = result["summary"]["balanced"]
    assert summary["counts"] == {"legitimate": 1, "phishing": 1}
    assert summary["rejected"] == {"phishing": 1}
    assert [m["threshold"] for m in summary["metrics"]] == [35, 65]
    assert summary["metrics"][0]["false_positive_rate"] == 0
    text = json.dumps(result)
    for secret in ("freemail.example", "Lunch", "192.0.2.10", "two.eml"):
        assert secret not in text


def test_duplicates_and_conflicting_labels(tmp_path: Path) -> None:
    manifest = _manifest(
        tmp_path,
        [
            ("a", PLAIN, "legitimate"),
            ("b", PLAIN, "legitimate"),
            ("c", LURE, "legitimate"),
            ("d", LURE, "phishing"),
        ],
    )
    assert [r["label"] for r in realworld.load(manifest)] == ["legitimate"]


def test_refuses_paths_inside_the_repository(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="outside the repository"):
        realworld.load(realworld.REPO / "manifest.csv")
    manifest = _manifest(tmp_path, [])
    with manifest.open("a", encoding="utf-8") as handle:
        handle.write(f"{Path(__file__).resolve()},phishing,x\n")
    with pytest.raises(ValueError, match="outside the repository"):
        realworld.load(manifest)


def test_near_duplicates_ignore_links_and_numbers() -> None:
    body = b"Subject: s\n\nPlease confirm your delivery details for this parcel today "
    first = corpora.keys(body + b"123 http://a.test/x", by_subject=False)
    second = corpora.keys(body + b"456 http://b.test/y", by_subject=False)
    assert first & second


def test_review_labels_are_well_formed() -> None:
    decisions = corpora.read_labels()
    assert set(decisions.values()) == {"p", "x"}
    assert sum(value == "p" for value in decisions.values()) >= 200
