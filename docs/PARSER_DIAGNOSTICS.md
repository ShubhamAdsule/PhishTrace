# V2.8A: real-world parser diagnostics

> Dated record from 2026-12-24.

Run on 2026-12-24 on Linux, not Windows. Same 209 phishing and 210 legitimate messages and pinned
sources as [REAL_WORLD_BENCHMARK.md](REAL_WORLD_BENCHMARK.md). No rule, weight, threshold or parsing
limit changed. Evaluation ran with no network access.

## Findings

| Question | Answer | Parser defect? |
|---|---|---|
| 155 of 209 phishing with under 20 words? | Measurement error in the V2.7 probe: it read only the plain-text part. With visible HTML text, 14 of 209 are under 20 words | No |
| 38 phishing without a usable From? | 26 had a bracketed address the strict parser refused (fixed). 12 remain | Partly |
| Brand rules rarely trigger? | 196 of 209 name none of the 13 listed brands in the sender name or subject | No: list coverage |
| Legitimate HTML scores high? | Forms, frames, non-HTTPS links, and captions such as `News.com: ...` over a tracking domain | No: rule behaviour |

- **The 14 short messages** are HTML with images and little text, and a separate standard-library
  extractor finds about the same words. This is consistent with image-based mail. No OCR is done.
- **The 12 without an address:** 5 only inside a comment, 3 with a doubled `@` from honeypot
  redaction, 2 empty or with no `@`, 2 with a comma for the dot in the domain. None is guessed.
- **Brands:** of the 11 messages naming a listed brand in the sender name, 9 fired `SND-004` and 1
  used disguised letters. The list holds 13 mostly US brands; this set has many others.

## Defects fixed

| Defect | Effect | Fix |
|---|---|---|
| Raw 8-bit header text lost every non-ASCII character | `Überweisung` became `berweisung`; a Cyrillic lookalike vanished. 67 phishing and 2 legitimate messages had such a From or Subject | Decode as UTF-8, else Windows-1252 |
| Malformed From gave no sender | 26 phishing messages lost sender checks | Use the single bracketed address outside quotes and comments, with a parsing warning |
| Whole header text returned as the "address" (found by test) | Invalid domain such as `example.net>` | An address containing `<` or `>` is not an address |

Fixtures: `backend/tests/test_parser_regressions.py`, synthetic only.

A recovered sender is a best reading of a malformed header, not a verified identity. The message is
marked partly analysed, which is why partial parses rose from 23 to 48 phishing messages.

## Before and after

| Coverage | Phishing before | after | Legitimate before | after |
|---|---|---|---|---|
| From address | 171/209 | 197/209 | 210/210 | 210/210 |
| 20 or more words (plain plus visible HTML) | 195/209 | 195/209 | 207/210 | 207/210 |

| Threshold | Version | TP | FP | FN | TN | Precision | Recall | F1 | FP rate |
|---|---|---|---|---|---|---|---|---|---|
| 35 | V2.7 | 80 | 28 | 129 | 182 | 0.741 | 0.383 | 0.505 | 0.133 |
| 35 | V2.8A | 83 | 28 | 126 | 182 | 0.748 | 0.397 | 0.519 | 0.133 |
| 65 | V2.7 | 10 | 1 | 199 | 209 | 0.909 | 0.048 | 0.091 | 0.005 |
| 65 | V2.8A | 11 | 1 | 198 | 209 | 0.917 | 0.053 | 0.100 | 0.005 |

37 phishing scores changed (18 up, 19 down, 3 newly at 35 or above, none lost). No legitimate score
changed. Scores fell where "no usable sender" (`SND-006`) no longer applies. Non-ASCII sender
domains (`SND-007`, 12) and mixed writing systems (`SND-012`, 7) are now visible.

Both synthetic benchmarks are unchanged. The V2.7 figures are kept as the historical record.

These defects were found on this set, so its figures are development results, not validation.

## Known gaps, not changed

- **Body limit.** 21 phishing messages exceed 200,000 characters. All lose links. In an experiment
  with a higher limit, 18 scored higher and 7 crossed 35; no score fell. Padding can therefore hide
  links. Changing this needs a decision on limits.
- Disguised or invisible characters in a brand name can now survive header decoding, and brand
  matching does not normalise them.
- Body parts with a missing or wrong charset can still lose characters.
- Cases analysed earlier keep their stored headers until the evidence is analysed again.
- Non-English wording remains unsupported.

## Development and validation split (plan, not yet built)

1. Group into campaigns before splitting: join messages that share an attachment hash, a non-shared
   link domain or sender domain, or a normalised subject or body template. Exclude mail providers,
   shorteners and hosting domains from the join.
2. Assign whole groups by hash of a fixed seed: about 60% development, 40% validation.
3. Tune only on development. Report validation once per release.

**The whole V2.7 set has been seen**, including aggregate errors, so its validation part is only a
guard against overfitting. It is not a fresh test.

## Options for fresh evaluation

| Option | Freshness and limits |
|---|---|
| Phishing Pot samples never reviewed (about 13,600 of 14,182 files) or added after commit `78fc627` | Unseen messages, same honeypot and possible shared campaigns; exclude any campaign already seen. Non-commercial |
| Nazario corpus, recent years (CC BY 4.0) | A different collector; needs the host to be reachable or a manual download |
| The analyst's own recent mail, or volunteers' with written consent, exported as `.eml` | Best source of modern legitimate mail with authentication results. Keep local, never commit, report only totals |
| Recent public mailing-list archives | Modern but narrow; header completeness and terms not checked |

For modern legitimate mail, include receipts, password resets, security alerts, invoices and
newsletters, in more than one language. Freeze labels and selection before running the engine.
