"""Score labelled real-world mail offline with the production pipeline.

  python -m benchmark.realworld --manifest FILE --out results.json

The manifest is a CSV with the columns path,label,source and optionally set; label is
"phishing" or "legitimate", paths may be relative to the manifest. Keep it, the mail and the
results outside the repository. Output holds hashes, scores and rule IDs, never message
content, subjects, addresses or file names. Nothing is opened, fetched or executed.
"""

import argparse
import csv
import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from benchmark.corpus import Fixture, Label
from benchmark.run import THRESHOLDS, metrics, offline, score_one
from phishtrace import ingestion, scoring

REPO = Path(__file__).resolve().parents[2]
LABELS = ("phishing", "legitimate")


def outside_repo(path: Path) -> Path:
    if path.resolve().is_relative_to(REPO):
        raise ValueError(f"Keep real mail and results outside the repository: {path.name}")
    return path.resolve()


def load(manifest: Path) -> list[dict[str, str]]:
    """Rows with absolute paths. Exact copies are kept once; label conflicts are dropped."""
    with outside_repo(manifest).open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    by_hash: dict[str, list[dict[str, str]]] = {}
    for row in rows:
        if row["label"] not in LABELS:
            raise ValueError(f"Unknown label: {row['label']}")
        path = outside_repo(manifest.parent / row["path"])
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        by_hash.setdefault(digest, []).append(
            {**row, "path": str(path), "sha256": digest, "set": row.get("set") or "balanced"}
        )
    return [same[0] for same in by_hash.values() if len({r["label"] for r in same}) == 1]


def evaluate_one(row: dict[str, str]) -> dict[str, Any]:
    keep = {"id": row["sha256"][:12], "label": row["label"]}
    keep |= {"source": row["source"], "set": row["set"]}
    label: Label = "phishing" if row["label"] == "phishing" else "legitimate"
    fixture = Fixture(keep["id"], label, "", "", Path(row["path"]).read_bytes())
    try:
        scored = score_one(fixture)
    except ingestion.RejectedMessage:
        return {**keep, "error": "rejected"}
    return {**scored, **keep}


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Messages the parser rejected are counted separately, never as true negatives."""
    scored = [r for r in rows if "error" not in r]
    out: dict[str, Any] = {
        "counts": dict(Counter(r["label"] for r in scored)),
        "rejected": dict(Counter(r["label"] for r in rows if "error" in r)),
        "partial_parse": dict(Counter(r["label"] for r in scored if r["parsing"] != "completed")),
        "metrics": [],
    }
    for threshold in THRESHOLDS:
        m = metrics(scored, threshold)
        legitimate, phishing = m["fp"] + m["tn"], m["tp"] + m["fn"]
        m["false_positive_rate"] = round(m["fp"] / legitimate, 3) if legitimate else None
        m["false_negative_rate"] = round(m["fn"] / phishing, 3) if phishing else None
        out["metrics"].append(m)
    fired: dict[str, Counter[str]] = {label: Counter() for label in LABELS}
    for row in scored:
        fired[row["label"]].update(rule for rule, points in row["rules"].items() if points)
    out["rules_with_points"] = {label: dict(c.most_common()) for label, c in fired.items()}
    return out


def evaluate(manifest: Path, workers: int = 2) -> dict[str, Any]:
    rows = load(manifest)
    with offline(), ThreadPoolExecutor(workers) as pool:
        results = list(pool.map(evaluate_one, rows))
    groups = {"balanced": [r for r in results if r["set"] == "balanced"]}
    if len(groups["balanced"]) != len(results):
        groups["all"] = results
    for source in sorted({r["source"] for r in results}):
        groups[source] = [r for r in results if r["source"] == source]
    return {
        "rule_version": scoring.RULE_VERSION,
        "summary": {name: summarise(members) for name, members in groups.items()},
        "results": results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=2)
    args = parser.parse_args()
    out = outside_repo(args.out)
    result = evaluate(args.manifest, args.workers)
    out.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result["summary"], indent=1))


if __name__ == "__main__":
    main()
