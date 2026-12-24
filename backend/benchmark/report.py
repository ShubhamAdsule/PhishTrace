"""Markdown for one benchmark run."""

from typing import Any

from benchmark.corpus import fixtures


def _rules(row: dict[str, Any]) -> str:
    counted = [f"{rule} +{points}" for rule, points in row["rules"].items() if points]
    return ", ".join(counted) or "none"


def _number(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def render(result: dict[str, Any]) -> str:
    about = {f.id: f for f in fixtures()}
    rows = result["results"]
    out = [
        "# Detection benchmark",
        "",
        "Synthetic messages only. These figures describe this corpus and are not an estimate of",
        "real-world accuracy.",
        "",
        "Run from `backend`: `python -m benchmark`. Add `--save` to record a new baseline.",
        "",
        f"Scoring rules {result['rule_version']}. Corpus SHA-256 `{result['corpus_sha256']}`.",
        "Offline, no lookups, so threat intelligence adds nothing.",
        "",
        "## Results on 40 labelled messages (20 phishing, 20 legitimate)",
        "",
        "| Threshold | TP | FP | FN | TN | Precision | Recall | F1 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for m in result["metrics"]:
        out.append(
            f"| {m['threshold']} | {m['tp']} | {m['fp']} | {m['fn']} | {m['tn']} "
            f"| {_number(m['precision'])} | {_number(m['recall'])} | {_number(m['f1'])} |"
        )
    for m in result["metrics"]:
        out += [
            "",
            f"### Confusion matrix at {m['threshold']}",
            "",
            "| | Flagged | Not flagged |",
            "|---|---|---|",
            f"| Phishing | {m['tp']} | {m['fn']} |",
            f"| Legitimate | {m['fp']} | {m['tn']} |",
        ]
    for m in result["metrics"]:
        threshold = m["threshold"]
        wrong = [
            r
            for r in rows
            if r["label"] != "ambiguous" and (r["score"] >= threshold) != (r["label"] == "phishing")
        ]
        out += [
            "",
            f"## Wrong at {threshold}",
            "",
            "| Message | Kind | Score | Counted rules | What it is |",
            "|---|---|---|---|---|",
        ]
        for r in wrong:
            kind = "False negative" if r["label"] == "phishing" else "False positive"
            out.append(
                f"| {r['id']} | {kind} | {r['score']} | {_rules(r)} | {about[r['id']].why} |"
            )
        if not wrong:
            out.append("| none | | | | |")
    out += [
        "",
        "## Ambiguous messages (not counted above)",
        "",
        "| Message | Score | Verdict | Parsing | Counted rules | What it is |",
        "|---|---|---|---|---|---|",
    ]
    for r in rows:
        if r["label"] == "ambiguous":
            out.append(
                f"| {r['id']} | {r['score']} | {r['verdict']} | {r['parsing']} | {_rules(r)} "
                f"| {about[r['id']].why} |"
            )
    out += [
        "",
        "## Every labelled message",
        "",
        "| Message | Score | Verdict | Counted rules | What it is |",
        "|---|---|---|---|---|",
    ]
    for r in rows:
        if r["label"] != "ambiguous":
            out.append(
                f"| {r['id']} | {r['score']} | {r['verdict']} | {_rules(r)} "
                f"| {about[r['id']].why} |"
            )
    return "\n".join(out) + "\n"
