# Real-world detection benchmark (V2.7)

> Dated record from 2026-12-24. The rules and weights (3.0) are unchanged in 3.0.1.

Run on 2026-12-24 in a Linux workspace, not on Windows. Scoring 3.0, no rule, weight or threshold
changes. Code under test matches the v2.6.0 analysis files. Offline: no lookups, and
the evaluation ran in an empty network namespace (`unshare -rn`).

This measures the engine on two old or narrow public sources. **It is not an estimate of accuracy
in any mailbox.**

These are the V2.7 results. Parser fixes and corrected diagnostics, including the From failures noted
below, are in [PARSER_DIAGNOSTICS.md](PARSER_DIAGNOSTICS.md).

## Headline results (209 phishing, 210 legitimate)

| Threshold | TP | FP | FN | TN | Precision | Recall | F1 | FP rate | FN rate |
|---|---|---|---|---|---|---|---|---|---|
| 35 | 80 | 28 | 129 | 182 | 0.741 | 0.383 | 0.505 | 0.133 | 0.617 |
| 65 | 10 | 1 | 199 | 209 | 0.909 | 0.048 | 0.091 | 0.005 | 0.952 |

| Confusion matrix at 35 | Flagged | Not flagged |
|---|---|---|
| Phishing | 80 | 129 |
| Legitimate | 28 | 182 |

| Confusion matrix at 65 | Flagged | Not flagged |
|---|---|---|
| Phishing | 10 | 199 |
| Legitimate | 1 | 209 |

No message was rejected. 23 phishing and 1 legitimate message were only partly parsed.

### All 4,086 unique legitimate messages

| Threshold | Easy ham FP rate (3,848) | Hard ham FP rate (238) | All ham FP rate |
|---|---|---|---|
| 35 | 0.034 | 0.424 | 0.057 |
| 65 | 0.001 | 0.008 | 0.001 |

The balanced set holds 20% hard ham, far more than the source (6%), so its false-positive rate and
precision are on the pessimistic side for this corpus. Precision also depends on the class mix: with
all ham and the same 209 phishing messages it is 0.257 at 35.

## Compared with the synthetic benchmark

| Set | Threshold | Precision | Recall | F1 |
|---|---|---|---|---|
| Synthetic original | 35 | 1.000 | 0.900 | 0.947 |
| Synthetic holdout | 35 | 0.944 | 0.850 | 0.895 |
| **Real-world balanced** | 35 | 0.741 | **0.383** | 0.505 |
| Synthetic original | 65 | 1.000 | 0.250 | 0.400 |
| Synthetic holdout | 65 | 1.000 | 0.050 | 0.095 |
| **Real-world balanced** | 65 | 0.909 | **0.048** | 0.091 |

The synthetic figures greatly overstate detection at threshold 35.

## Read these before using the numbers

1. **Authentication results separate the classes by age, not only by intent.** All 209 phishing
   messages carry authentication results; none of the 210 legitimate ones (2002) do. So the
   balanced false-positive figures never exercise the SPF, DKIM or DMARC rules. With those points removed,
   phishing recall falls from 0.383 to 0.282 at 35 and from 0.048 to 0.024 at 65.
2. **Era.** Legitimate mail is from 2002, much of it technical mailing lists. `URL-012` (no HTTPS),
   `SND-002` and `SND-010` fire on most of it, which reflects that period.
3. **Phishing is honeypot mail** from one collector, with recipient addresses redacted, mostly
   2023 to 2026. It is not representative of targeted or business email compromise attacks.
4. **Labels are one reviewer's judgement** (the AI assistant that built this), made from sender,
   subject and the first words of the text, before scoring. No second reviewer checked them.
5. **The reviewer had written the V2.5 and V2.6 rules' code**, so the labelling was not independent
   of knowledge about the engine.

## Weaknesses found

- **Non-English phishing.** Wording rules (`TXT-*`) fired on 27 of 72 English phishing messages and
  8 of 132 in other languages. Recall at 35 was 34/72 (0.47) against 44/132 (0.33). Language was
  guessed from common English words, so treat the split as approximate.
- **Scores bunch below the thresholds.** 70 phishing messages were rated suspicious, 66 low risk,
  42 no strong indicators, 21 inconclusive and only 10 likely phishing.
- **Weak signals carry much of the evidence.** The most common phishing findings were hidden HTML
  (`HTM-006`, 4 points, 109 messages) and non-HTTPS links (`URL-012`, 3 points, 104).
- **Brand impersonation often goes unrecognised.** Every phishing label requires impersonation, yet
  the brand rules fired on few messages: `IMP-001` 1, `SND-004` 5, `URL-005` 25.
- **No usable From address** (`SND-006`) on 38 phishing messages. Whether this is how they were
  sent, the honeypot's redaction or a parsing gap has not been checked.
- **Legitimate HTML mail.** Hard ham is flagged at 0.424, mostly through forms, frames, mismatched
  link text and non-HTTPS links together.

## Datasets

| | Phishing | Legitimate |
|---|---|---|
| Source | [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot) | SpamAssassin public corpus, via npm `@stdlib/datasets-spam-assassin` 0.2.3 |
| Version | commit `78fc6276213ebf1518f1320f01f156a654bff152` | tarball SHA-256 `8d15982711d6fa4b415fa84e83f654b34ac06db49f120eb9a3d33dd3346622cb` |
| Provenance | Real mail received by the maintainer's honeypot addresses | Hand-collected ham; [corpus readme](https://spamassassin.apache.org/old/publiccorpus/readme.html) |
| Terms | CC BY-NC 4.0: attribution, **non-commercial use only** | Senders keep copyright; published for filter testing. Package is Apache-2.0; its data notice says PDDL 1.0 |
| Integrity | Pinned commit | 4,149 of 4,150 files match the MD5 in their original names |

The npm package is a redistribution; the Apache host was not reachable from the workspace. The
Nazario phishing corpus (CC BY 4.0) was not reachable either and was not used.

Do not use Phishing Pot for a commercial product without the maintainer's permission.

## Selection

- Seed `20261224`; code in `backend/benchmark/corpora.py`, which never calls the detection engine.
- Duplicates: identical bytes, or identical text once links, addresses and digits are removed. For
  phishing, an identical subject also counts.
- Phishing: candidates in seeded random order. After the first 140, obvious gambling spam was
  skipped by keyword. 514 were reviewed: 209 accepted, 305 excluded.
- Accepted only if the message impersonates an identifiable organisation or service to get an
  account action, payment, personal data or a prize claim. Advertising, gambling, dating,
  advance-fee and unclear messages were excluded. Decisions: `backend/benchmark/realworld_labels.csv`.
- Legitimate: 168 easy and 42 hard ham in seeded random order. SpamAssassin spam folders unused.
- Fingerprint of the balanced set: `aaf70ca4af4418f189bbe01135648b2c154409093189d3133ceb8a3c43ef8f6f`.

## Reproducing

Phishing samples are live malicious content, and some carry malicious attachments. Antivirus may
quarantine them, which changes the sample. Do this only on a machine where that is acceptable, in a
folder outside the repository and `data/`. Never open the files in a mail client or browser.

From the repository root, in PowerShell:

```powershell
$repo = (Get-Location).Path
$work = "$HOME\phish-data"   # any folder outside the repository
git clone https://github.com/rf-peixoto/phishing_pot "$work\pot"
git -C "$work\pot" checkout 78fc6276213ebf1518f1320f01f156a654bff152
cd $work
npm.cmd pack @stdlib/datasets-spam-assassin@0.2.3
tar -xzf stdlib-datasets-spam-assassin-0.2.3.tgz
cd "$repo\backend"
.\.venv\Scripts\python.exe -m benchmark.corpora --pot "$work\pot" --ham "$work\package\data" --out "$work\manifest.csv"
.\.venv\Scripts\python.exe -m benchmark.realworld --manifest "$work\manifest.csv" --out "$work\results.json"
```

The run takes about 15 minutes on two cores. These Windows commands have not been run.

## Next steps (not done here)

Tuning against this set would make it useless as a measure, so split it first: one part to study,
one kept unseen. A modern, permissioned set of legitimate mail is the most important missing piece.
