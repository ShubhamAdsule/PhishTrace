"""Build a manifest of public real-world mail for benchmark.realworld.

Sampling, de-duplication and label review never use the detection engine, so results
cannot leak into the selection. Datasets stay outside the repository.

  Phishing: rf-peixoto/phishing_pot (CC BY-NC 4.0). The source mixes in ordinary spam, so
            only messages marked "p" in realworld_labels.csv are used.
  Legitimate: SpamAssassin public corpus ham, as packaged in
            @stdlib/datasets-spam-assassin. Each file is checked against its original MD5.

  python -m benchmark.corpora --pot DIR --candidates 100 --skip 0     (review listing)
  python -m benchmark.corpora --pot DIR --ham DIR --out manifest.csv  (manifest)
"""

import argparse
import csv
import email
import hashlib
import html
import random
import re
from collections.abc import Iterator
from email import policy
from email.message import Message
from pathlib import Path

SEED = 20261224
PER_CLASS = 210
HARD_HAM = 42
# Obvious gambling spam, left out of review to save reading. It is never labelled phishing.
GAMBLING = re.compile(r"(?i)casino|free ?spins?|freispiele|\bspins\b|no deposit")
LABELS = Path(__file__).resolve().parent / "realworld_labels.csv"


def _header(message: Message, name: str) -> str:
    try:
        return " ".join(str(message.get(name, "")).split())
    except Exception:  # hostile headers can break the parser
        return ""


def visible_text(message: Message) -> str:
    """Rough inert text for de-duplication and review. Nothing is rendered or fetched."""
    plain: list[str] = []
    markup: list[str] = []
    for part in message.walk():
        kind = part.get_content_type()
        if part.is_multipart() or kind not in ("text/plain", "text/html"):
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, bytes):
            continue
        charset = str(part.get_content_charset() or "utf-8")
        try:
            text = payload[:200_000].decode(charset, "replace")
        except (LookupError, ValueError):
            text = payload[:200_000].decode("utf-8", "replace")
        (plain if kind == "text/plain" else markup).append(text)
    text = " ".join(plain).strip()
    if not text:
        stripped = re.sub(r"(?is)<(style|script|head)\b.*?</\1>|<[^>]*>", " ", " ".join(markup))
        text = html.unescape(stripped)
    return " ".join(text.split())


def _normal(text: str) -> str:
    return re.sub(r"https?://\S+|\S+@\S+|[\W\d_]+", "", text.lower())


def keys(data: bytes, by_subject: bool) -> set[str]:
    """Two messages sharing any key are treated as duplicates."""
    message = email.message_from_bytes(data, policy=policy.default)
    body, subject = _normal(visible_text(message)), _normal(_header(message, "subject"))
    found = {"raw:" + hashlib.sha256(data).hexdigest()}
    if len(body) >= 40:
        found.add("body:" + body[:2000])
    if by_subject and len(subject) >= 12:
        found.add("subject:" + subject)
    return found


def unique(paths: list[Path], by_subject: bool) -> Iterator[Path]:
    seen: set[str] = set()
    for path in paths:
        found = keys(path.read_bytes(), by_subject)
        if not found & seen:
            yield path
        seen |= found


def phishing_order(pot: Path) -> list[Path]:
    paths = sorted((pot / "email").glob("*.eml"), key=lambda p: p.name)
    random.Random(SEED).shuffle(paths)  # noqa: S311 - reproducible sample
    return paths


def read_labels(path: Path = LABELS) -> dict[str, str]:
    with path.open(encoding="utf-8", newline="") as handle:
        return {row["file"]: row["decision"] for row in csv.DictReader(handle)}


def ham_sample(ham: Path) -> tuple[list[Path], list[Path], int]:
    """Balanced sample, every other unique ham message, and the count failing its checksum."""
    groups: dict[str, list[Path]] = {"easy": [], "hard": []}
    failed = 0
    for folder in ("easy-ham-1", "easy-ham-2", "hard-ham-1"):
        for path in sorted((ham / folder).glob("*.txt")):
            digest = hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()
            if digest != path.name.split(".")[1]:
                failed += 1
                continue
            groups[folder[:4]].append(path)
    ordered = list(unique(groups["easy"] + groups["hard"], by_subject=False))
    random.Random(SEED).shuffle(ordered)  # noqa: S311 - reproducible sample
    hard = [p for p in ordered if p.parent.name.startswith("hard")][:HARD_HAM]
    easy = [p for p in ordered if p.parent.name.startswith("easy")][: PER_CLASS - HARD_HAM]
    chosen = set(hard + easy)
    return easy + hard, [p for p in ordered if p not in chosen], failed


def _listing(pot: Path, skip: int, count: int) -> None:
    for index, path in enumerate(unique(phishing_order(pot), by_subject=True)):
        if index < skip:
            continue
        if index >= skip + count:
            break
        data = path.read_bytes()
        message = email.message_from_bytes(data, policy=policy.default)
        sender = _header(message, "from")[:40]
        text = visible_text(message)[:60]
        if GAMBLING.search(f"{sender} {_header(message, 'subject')} {text}"):
            continue
        number = path.stem.removeprefix("sample-")
        line = f"{number}|{sender}|{_header(message, 'subject')[:55]}|{text}"
        print(line.encode("utf-8", "replace").decode())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pot", type=Path, required=True)
    parser.add_argument("--ham", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--candidates", type=int)
    parser.add_argument("--skip", type=int, default=0)
    args = parser.parse_args()
    if args.candidates:
        _listing(args.pot, args.skip, args.candidates)
        return
    if not args.ham or not args.out:
        parser.error("--ham and --out are required to build a manifest")
    decisions = read_labels()
    reviewed = [p for p in phishing_order(args.pot) if decisions.get(p.name) == "p"]
    phishing = list(unique(reviewed, by_subject=True))[:PER_CLASS]
    sample, rest, failed = ham_sample(args.ham)
    with args.out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["path", "label", "source", "set"])
        for path in phishing:
            writer.writerow([path.resolve(), "phishing", "phishing_pot", "balanced"])
        for name, paths in (("balanced", sample), ("extra_ham", rest)):
            for path in paths:
                source = "sa_hard_ham" if path.parent.name.startswith("hard") else "sa_easy_ham"
                writer.writerow([path.resolve(), "legitimate", source, name])
    counts = f"phishing {len(phishing)}, ham {len(sample)} + {len(rest)} extra"
    print(f"{counts}, checksum fail {failed}")


if __name__ == "__main__":
    main()
