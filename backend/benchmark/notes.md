## Method

- The original corpus and labels are unchanged since version 2.4. `baseline_v2.json` keeps the
  version 2.0 results, and a test checks that version 2.0 scoring still reproduces them.
- The holdout (`holdout.py`, 20 phishing and 20 legitimate near-matches) was written, scored with
  version 2.0 and fingerprinted before any version 3.0 rule was written.
- Version 3.0 rules were designed with the original corpus and its misses in view, so the original
  figures are development figures. The holdout is the better check.
- The holdout's results were seen after the first version 3.0 run. Two further rule fixes followed,
  both aimed at original-corpus misses; holdout figures did not move. No rule targets its misses.
- Each message goes through the production parser and `scoring.score` with no lookups.

## Version 3.0 rules

| Rule | Needs | Points |
|---|---|---|
| CRD-001 | credential or card request plus a doubtful destination or identity | 35 |
| IMP-001 | a domain borrowing a brand's or the recipient's name | 20 |
| BEC-001 | changed payment account and a payment request | 35 |
| BEC-002 | gift card purchase and codes or secrecy | 35 |
| BEC-003 | money transfer, urgency and secrecy | 35 |
| LNK-001 | disguised link with sign-in, fee or forced-action wording | 15 |
| ATX-001 | risky attachment and wording that pushes the reader to open it | 15 |

Thresholds (35 and 65) and existing weights are unchanged. Wording already counted by a combination
is not counted again, and only the strongest payment fraud rule counts.

## Known gaps

- Threshold 65 recall stays low: most detections reach "suspicious", not "likely phishing".
- Original misses: a disguised link with no other signal (P10) and a callback scam (P20).
- Holdout misses: a lookalike of the recipient's domain or a brand in a link with no request
  (HP07, HP20) and a callback scam (HP16).
- The holdout false positive (HL13, a source code zip) comes from an unchanged version 2.0 rule.
- Attached emails: their bodies, links and attachments are analyzed, but the inner sender and
  headers are not.

## Limitations

- Each set has 40 labelled messages, so one message moves recall by 5 points.
- One author wrote both sets and the rules. The holdout is not an independent sample.
- Wording rules are English only and can be evaded by rephrasing.
- Reserved domains have no reputation or age. Real mail is messier and more varied.
- These results say nothing about accuracy in real use.
