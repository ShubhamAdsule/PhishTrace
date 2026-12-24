# Detection engine

Deterministic rules, no machine learning. Scoring rules version 3.0.

## Three separate measures

| Measure | Meaning |
| --- | --- |
| Risk score (0 to 100) | Points from matched rules. **It is not a probability.** |
| Evidence confidence (low, medium, high) | How many independent categories support the score, and whether a provider corroborates it |
| Analysis coverage (%) | Share of the applicable checks that could actually be assessed |

A missing header, an unrun lookup or an uninspected file lowers coverage. It never lowers the score and never means "clean".

## Score

Each rule counts once. Correlated findings are de-duplicated. Points are summed per category up to its cap, then limited to 100.

| Category | Cap |
| --- | --- |
| sender | 35 |
| authentication | 35 |
| routing | 10 |
| url | 45 |
| html | 30 |
| attachment | 55 |
| content | 15 |
| intel | 60 |

## Verdicts

| Verdict | When |
| --- | --- |
| Likely phishing | 65 or more |
| Suspicious | 35 or more |
| Inconclusive | Below 35, and parsing was partial or coverage is under 50% |
| Low risk | 15 or more |
| No strong indicators | Below 15 |

An analyst can override the verdict with a written justification. The calculated score stays visible.
Cases scored before version 2.0 keep their original score and are labelled 1.0. Re-assessment is an explicit action and both results stay in the history.

Version 3.0 adds the combination rules CRD-001, IMP-001, BEC-001 to 003, LNK-001 and ATX-001 (`phishtrace/detection.py`). Stored assessments are not rewritten. Version 2.0 can still be reproduced, and re-analyzing a case adds a 3.0 assessment to its history. See `DETECTION_BENCHMARK.md`.

SPF, DKIM and DMARC are read from headers and are never independently verified. All three failing on their own reach the authentication cap (35, Suspicious), not Likely phishing.

## Rules

| Rule | Points | Why it matters |
| --- | --- | --- |
| ATT-001 | 45 | Opening this file could run code. |
| ATT-002 | 25 | The name suggests a document but the real extension differs. |
| ATT-003 | 30 | The name can display reversed, hiding the extension. |
| ATT-004 | 25 | The document format can carry macros. None were run. |
| ATT-005 | 25 | HTML and SVG files run script in a browser. |
| ATT-006 | 35 | The archive lists a member that could run code. |
| ATT-007 | 20 | Encrypted archives cannot be inspected and can carry a password lure. |
| ATT-008 | 15 | The file signature does not match the extension. |
| ATT-009 | 8 | Containers can hide the real payload type. |
| ATT-010 | 20 | The PDF declares script, launch or automatic actions. |
| ATT-011 | 15 | The document references an external resource that could be fetched. |
| ATT-012 | 15 | A QR code moves the link to a phone, outside mail filtering. |
| ATT-013 | 10 | The PDF is encrypted, so its content was not inspected. |
| AUTH-001 | 12 | A header reports that SPF did not pass. Forwarding can cause this. |
| AUTH-002 | 12 | A header reports that DKIM did not pass. Modification can cause this. |
| AUTH-003 | 25 | A header reports a DMARC failure for the From domain. |
| AUTH-004 | 10 | Headers disagree about an authentication result. |
| AUTH-005 | 5 | No DKIM signature names the From domain. Third-party senders do this. |
| HTM-001 | 25 | A password field inside an email is a credential collection pattern. |
| HTM-002 | 12 | The message contains a form that would submit data. |
| HTM-003 | 12 | Script is unusual in email. It was not run. |
| HTM-004 | 15 | The HTML would redirect the reader. |
| HTM-005 | 8 | A frame would load other content. |
| HTM-006 | 4 | Hidden text is used by templates and by filter evasion. |
| HTM-007 | 8 | A large encoded block is embedded in the HTML. |
| HTM-008 | 0 | A tiny remote image can report that the message was opened. |
| RTE-001 | 4 | Server timestamps are out of order: clock error or forged headers. |
| RTE-002 | 3 | Without Received headers the delivery path cannot be traced. |
| RTE-003 | 5 | The claimed send time is far from the first server's time. |
| RTE-004 | 3 | Legitimate mail systems normally add a Message-ID. |
| RTE-005 | 4 | The Date header is later than the last server that handled it. |
| SND-001 | 15 | Replies would go to a different organisation than the sender. |
| SND-002 | 8 | The bounce address is on another domain. Mailing services do this too. |
| SND-003 | 20 | The display name contains an address that is not the real one. |
| SND-004 | 20 | The display name claims a brand whose domains do not match. |
| SND-005 | 20 | Several From headers can show different senders in different clients. |
| SND-006 | 10 | The message has no usable sender address. |
| SND-007 | 20 | Non-ASCII or punycode domains can imitate familiar names. |
| SND-008 | 20 | Direction override characters can disguise how text reads. |
| SND-009 | 20 | The domain is very close to a known brand domain. |
| SND-010 | 5 | The Sender header names a different domain from From. |
| SND-011 | 0 | The Message-ID was generated under another domain. Often benign. |
| SND-012 | 20 | A domain label mixes writing systems, a homoglyph technique. |
| TI-001 | 50 | At least one provider reports an indicator as malicious. |
| TI-002 | 20 | At least one provider reports an indicator as suspicious. |
| TXT-001 | 7 | Urgency is common in phishing and in legitimate notices. |
| TXT-002 | 10 | The wording asks for sign-in or credential action. |
| TXT-003 | 6 | The wording concerns payment, a common fraud goal. |
| URL-001 | 25 | The visible link text names a different domain from the target. |
| URL-002 | 20 | Links to bare IP addresses avoid domain reputation. |
| URL-003 | 25 | Text before @ can make a link look like another host. |
| URL-004 | 20 | The link host can visually imitate another domain. |
| URL-005 | 20 | A brand name appears in a host the brand does not own. |
| URL-006 | 20 | Script, data and file links can run content directly. |
| URL-007 | 10 | Shorteners hide the destination. PhishTrace does not resolve them. |
| URL-008 | 15 | The link would download a program or archive. |
| URL-009 | 15 | Encoding the host name hides where the link goes. |
| URL-010 | 8 | An unusual port can indicate an ad hoc server. |
| URL-011 | 5 | Many subdomains can push the real domain out of view. |
| URL-012 | 3 | Plain HTTP offers no transport protection. |
| URL-013 | 8 | Heavy percent-encoding can conceal the address or its parameters. |

## Starting priority

Set once, when a case is created: high for a likely phishing score or an attachment that could run code (program, script, risky archive member, macro document, HTML or SVG); low for no strong indicators; otherwise medium. An analyst's change is kept through re-assessment.

## Benchmark and its limits

`backend/tests/test_benchmark.py` holds a handful of synthetic messages: benign (including a newsletter and a forward), suspicious, phishing, and authentication failure alone. They were written together with the rules, so they only catch regressions. They give no accuracy figure; measured results and their limits are in DETECTION_BENCHMARK.md and REAL_WORLD_BENCHMARK.md. The brand list and wording rules are short and English only.

## MITRE ATT&CK

Mappings (`mitre.py`) are shown only when a matching rule fired, with the rule evidence, a confidence and the official reference. They describe what a message attempts, never that a user opened it or was compromised. IDs were checked against attack.mitre.org (v20) on 2026-12-22.

## Playbooks

Credential phishing, suspicious attachment, business email compromise, QR code phishing, sender impersonation, suspicious link.

Containment steps are advice that needs approval. PhishTrace takes no containment action.
