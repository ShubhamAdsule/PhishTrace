# Detection benchmark

Synthetic messages only. These figures describe this corpus and are not an estimate of
real-world accuracy.

Run from `backend`: `python -m benchmark`. Add `--save` to record a new baseline.

Scoring rules 3.0. Corpus SHA-256 `0e93084687326c0c961da1318bf45a7f9b1374ea11ff0c0937912a8e29f34310`.
Offline, no lookups, so threat intelligence adds nothing.

## Results on 40 labelled messages (20 phishing, 20 legitimate)

| Threshold | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|
| 35 | 18 | 0 | 2 | 20 | 1.000 | 0.900 | 0.947 |
| 65 | 5 | 0 | 15 | 20 | 1.000 | 0.250 | 0.400 |

### Confusion matrix at 35

| | Flagged | Not flagged |
|---|---|---|
| Phishing | 18 | 2 |
| Legitimate | 0 | 20 |

### Confusion matrix at 65

| | Flagged | Not flagged |
|---|---|---|
| Phishing | 5 | 15 |
| Legitimate | 0 | 20 |

## Wrong at 35

| Message | Kind | Score | Counted rules | What it is |
|---|---|---|---|---|
| P10 | False negative | 25 | URL-001 +25 | Link text shows one domain and goes to another |
| P20 | False negative | 7 | TXT-001 +7 | Fake purchase confirmation asking the reader to phone |

## Wrong at 65

| Message | Kind | Score | Counted rules | What it is |
|---|---|---|---|---|
| P02 | False negative | 35 | CRD-001 +35 | Mailbox full lure with passing authentication on the attacker domain |
| P03 | False negative | 35 | CRD-001 +35 | Shared document lure |
| P05 | False negative | 35 | HTM-001 +25, TXT-002 +10 | Password form inside the message body |
| P06 | False negative | 62 | CRD-001 +35, SND-004 +20, TXT-001 +7 | Known brand in the display name from an unrelated domain |
| P07 | False negative | 62 | CRD-001 +35, IMP-001 +20, TXT-001 +7 | Lookalike of the recipient's own domain |
| P08 | False negative | 38 | URL-002 +20, LNK-001 +15, URL-012 +3 | Delivery company lure asking for a small fee |
| P10 | False negative | 25 | URL-001 +25 | Link text shows one domain and goes to another |
| P11 | False negative | 45 | URL-003 +25, URL-002 +20 | Credentials placed before the at sign in a URL |
| P12 | False negative | 40 | SND-007 +20, URL-004 +20 | Punycode lookalike domain |
| P14 | False negative | 40 | ATT-004 +25, ATX-001 +15 | Macro-enabled document |
| P15 | False negative | 45 | ATT-001 +45 | Executable with a double extension |
| P16 | False negative | 35 | BEC-003 +35 | Executive asks for an urgent secret transfer from free mail |
| P17 | False negative | 50 | BEC-001 +35, SND-001 +15 | Supplier changes bank details from a lookalike domain |
| P18 | False negative | 35 | BEC-002 +35 | Gift card request |
| P20 | False negative | 7 | TXT-001 +7 | Fake purchase confirmation asking the reader to phone |

## Ambiguous messages (not counted above)

| Message | Score | Verdict | Parsing | Counted rules | What it is |
|---|---|---|---|---|---|
| A01 | 45 | suspicious | completed | CRD-001 +35, URL-002 +10 | Colleague forwards a suspicious message and asks about it |
| A02 | 0 | no_strong_indicators | completed | none | Forwarded newsletter |
| A03 | 0 | no_strong_indicators | completed | none | Suspicious message attached as an email file |
| A04 | 3 | no_strong_indicators | completed | RTE-002 +3 | Unknown sender, no authentication, one link |
| A05 | 0 | no_strong_indicators | completed | none | Short message with a shortened link |
| A06 | 0 | no_strong_indicators | completed | none | Cold sales approach asking for a reply |
| A07 | 16 | inconclusive | completed | SND-006 +10, RTE-002 +3, RTE-004 +3 | From header is not an address |
| A08 | 16 | inconclusive | completed | SND-006 +10, RTE-002 +3, RTE-004 +3 | No From or Subject header |
| A09 | 6 | inconclusive | partial | RTE-002 +3, RTE-004 +3 | Multipart message cut off before its closing boundary |
| A10 | 0 | no_strong_indicators | completed | none | Empty body from a known colleague |

## Every labelled message

| Message | Score | Verdict | Counted rules | What it is |
|---|---|---|---|---|
| L01 | 0 | no_strong_indicators | none | Monthly product newsletter with tracking links on a mail vendor |
| L02 | 0 | no_strong_indicators | none | Sales newsletter with urgent marketing wording |
| L03 | 0 | no_strong_indicators | none | Community digest without HTML |
| L04 | 0 | no_strong_indicators | none | Supplier invoice with a PDF |
| L05 | 0 | no_strong_indicators | none | Subscription receipt with a portal link |
| L06 | 7 | no_strong_indicators | TXT-001 +7 | Overdue reminder that uses urgent wording |
| L07 | 0 | no_strong_indicators | none | Sign-in code |
| L08 | 0 | no_strong_indicators | none | One-time code for a payment |
| L09 | 10 | no_strong_indicators | TXT-002 +10 | New device notice |
| L10 | 10 | no_strong_indicators | TXT-002 +10 | Requested password reset with a token link |
| L11 | 7 | no_strong_indicators | TXT-001 +7 | Password changed confirmation |
| L12 | 0 | no_strong_indicators | none | Password expiry reminder from the company's own IT |
| L13 | 0 | no_strong_indicators | none | Meeting follow-up |
| L14 | 0 | no_strong_indicators | none | Colleague asks for an ordinary payment approval |
| L15 | 0 | no_strong_indicators | none | Document share with a link |
| L16 | 0 | no_strong_indicators | none | Calendar file from a partner |
| L17 | 8 | no_strong_indicators | ATT-009 +8 | Archive of documents from a colleague |
| L18 | 15 | low_risk | SND-001 +15 | Support ticket update with a separate reply address |
| L19 | 0 | no_strong_indicators | none | Internal notice with no authentication results |
| L20 | 12 | no_strong_indicators | AUTH-001 +12 | Forwarding service broke SPF while DKIM and DMARC pass |
| P01 | 83 | likely_phishing | CRD-001 +35, AUTH-003 +25, URL-001 +10, AUTH-001 +6, TXT-001 +7 | Account suspension threat with a disguised link |
| P02 | 35 | suspicious | CRD-001 +35 | Mailbox full lure with passing authentication on the attacker domain |
| P03 | 35 | suspicious | CRD-001 +35 | Shared document lure |
| P04 | 81 | likely_phishing | ATT-005 +25, AUTH-003 +25, ATX-001 +15, AUTH-001 +6, TXT-002 +10 | Password form inside an HTML attachment |
| P05 | 35 | suspicious | HTM-001 +25, TXT-002 +10 | Password form inside the message body |
| P06 | 62 | suspicious | CRD-001 +35, SND-004 +20, TXT-001 +7 | Known brand in the display name from an unrelated domain |
| P07 | 62 | suspicious | CRD-001 +35, IMP-001 +20, TXT-001 +7 | Lookalike of the recipient's own domain |
| P08 | 38 | suspicious | URL-002 +20, LNK-001 +15, URL-012 +3 | Delivery company lure asking for a small fee |
| P09 | 66 | likely_phishing | CRD-001 +35, AUTH-003 +25, AUTH-001 +6 | Tax refund lure |
| P10 | 25 | low_risk | URL-001 +25 | Link text shows one domain and goes to another |
| P11 | 45 | suspicious | URL-003 +25, URL-002 +20 | Credentials placed before the at sign in a URL |
| P12 | 40 | suspicious | SND-007 +20, URL-004 +20 | Punycode lookalike domain |
| P13 | 87 | likely_phishing | ATT-006 +35, AUTH-003 +25, AUTH-001 +6, ATT-009 +8, TXT-001 +7, TXT-003 +6 | Script inside a ZIP presented as an invoice |
| P14 | 40 | suspicious | ATT-004 +25, ATX-001 +15 | Macro-enabled document |
| P15 | 45 | suspicious | ATT-001 +45 | Executable with a double extension |
| P16 | 35 | suspicious | BEC-003 +35 | Executive asks for an urgent secret transfer from free mail |
| P17 | 50 | suspicious | BEC-001 +35, SND-001 +15 | Supplier changes bank details from a lookalike domain |
| P18 | 35 | suspicious | BEC-002 +35 | Gift card request |
| P19 | 85 | likely_phishing | BEC-001 +35, AUTH-003 +25, SND-001 +15, AUTH-001 +6, AUTH-002 +4 | Payroll diversion with a mismatched reply address |
| P20 | 7 | no_strong_indicators | TXT-001 +7 | Fake purchase confirmation asking the reader to phone |

## Version 2.0 against current rules

| Set | Rules | Threshold | Precision | Recall | F1 | False positives |
|---|---|---|---|---|---|---|
| original | 2.0 | 35 | 1.000 | 0.400 | 0.571 | 0 |
| original | 2.0 | 65 | 1.000 | 0.150 | 0.261 | 0 |
| original | 3.0 | 35 | 1.000 | 0.900 | 0.947 | 0 |
| original | 3.0 | 65 | 1.000 | 0.250 | 0.400 | 0 |
| holdout | 2.0 | 35 | 0.833 | 0.250 | 0.385 | 1 |
| holdout | 2.0 | 65 | n/a | 0.000 | 0.000 | 0 |
| holdout | 3.0 | 35 | 0.944 | 0.850 | 0.895 | 1 |
| holdout | 3.0 | 65 | 1.000 | 0.050 | 0.095 | 0 |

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
