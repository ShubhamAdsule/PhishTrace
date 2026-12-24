"""python -m benchmark [--save]. --save replaces the recorded baseline."""

import argparse
import json
from pathlib import Path

from benchmark.holdout import holdout
from benchmark.report import render
from benchmark.run import run
from phishtrace import scoring

HERE = Path(__file__).resolve().parent
BASELINE = HERE / "baseline.json"
HOLDOUT = HERE / "holdout_baseline.json"


def _compare() -> str:
    lines = [
        "## Version 2.0 against current rules",
        "",
        "| Set | Rules | Threshold | Precision | Recall | F1 | False positives |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, corpus in (("original", None), ("holdout", holdout())):
        for version in (scoring.CORRELATED_VERSION, scoring.RULE_VERSION):
            for m in run(version, corpus)["metrics"]:
                values = " | ".join(
                    "n/a" if m[k] is None else f"{m[k]:.3f}" for k in ("precision", "recall", "f1")
                )
                lines.append(f"| {name} | {version} | {m['threshold']} | {values} | {m['fp']} |")
    return "\n".join(lines) + "\n"


DOCUMENT = HERE.parents[1] / "docs" / "DETECTION_BENCHMARK.md"
NOTES = HERE / "notes.md"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true", help="record results as the baseline")
    args = parser.parse_args()
    result = run()
    held = run(corpus=holdout())
    text = f"{render(result)}\n{_compare()}"
    print(text)
    if args.save:
        BASELINE.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8", newline="\n")
        HOLDOUT.write_text(json.dumps(held, indent=1) + "\n", encoding="utf-8", newline="\n")
        notes = NOTES.read_text(encoding="utf-8") if NOTES.exists() else ""
        DOCUMENT.write_text(f"{text}\n{notes}", encoding="utf-8", newline="\n")
        return
    if BASELINE.exists() and json.loads(BASELINE.read_text(encoding="utf-8")) != result:
        raise SystemExit("Results differ from the recorded baseline.")
    if HOLDOUT.exists() and json.loads(HOLDOUT.read_text(encoding="utf-8")) != held:
        raise SystemExit("Holdout results differ from the recorded baseline.")


if __name__ == "__main__":
    main()
