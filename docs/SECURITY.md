# Security

PhishTrace handles content written by attackers. This document defines what must be protected, from whom, and how. "Built" means implemented and tested by its author. There has been no independent security assessment.

## Assets

- Original evidence and its integrity
- Confidential email content and personal data
- Threat intelligence API keys
- The analyst's computer
- The correctness of findings and verdicts

## Trust boundaries

1. **Email content to backend.** Everything inside an email is hostile: headers, bodies, filenames, URLs, attachments.
2. **Browser to backend.** Any website open in the analyst's browser can send requests to loopback ports.
3. **Backend to external providers.** Data leaves the computer, and responses are untrusted input.

## Threats and controls

| Threat | Control | Status |
| --- | --- | --- |
| Access from another machine | Both services bind to `127.0.0.1`; the host is not configurable | Done, M00 |
| Another website reading API data | CORS allows one exact origin, without credentials | Done, M00 |
| DNS rebinding | Backend rejects unexpected Host headers | Done, M00 |
| Another website submitting data (CSRF) | Server-side Origin check on every state-changing request | Built, M01 |
| XSS from email content | React escaping; lint rule against raw HTML | Done, M00 |
| XSS, second layer | Content security policy blocking inline script and all remote resources | Built, M01 |
| Resource exhaustion | Limits on size, nesting, part count, header size and time | Built, M01 |
| Path traversal | Files stored under generated names; original names kept only as data | Built, M01 |
| Evidence tampering | Write-once original, SHA-256 on intake, verified before reports | Built, M01 |
| Malicious attachments | Static inspection only; never opened, executed or fully decompressed | Built, M03 |
| Tracking or detonation through URLs | URLs are parsed as text; never resolved or requested; not clickable | Built, M03 |
| SSRF through enrichment | Requests only to a fixed list of provider hosts; no redirects; indicators are parameters, never destinations | Built, M04 |
| Leaking confidential data | Explicit consent per lookup; indicators only, never whole emails or attachments | Built, M04 |
| API key exposure | Keys only in the backend environment; never logged or returned | Built, M04 |
| CSV formula injection | Escape cells that begin with formula characters | Built, M08 |
| PDF markup or remote image injection | All report text is escaped; no links are created | Built, M08 |
| Compromised dependencies | Few dependencies; exact versions and hashes locked | Done, M00 |

CORS alone does not stop CSRF. A cross-site form upload is a "simple request" that the browser sends without a preflight, and CORS only hides the response. The backend therefore rejects any state-changing request whose Origin is not the frontend.

## Parsing limits

Still to be confirmed against realistic samples:

| Limit | Value |
| --- | --- |
| Message size | 25 MB |
| MIME nesting depth | 10 |
| MIME parts | 200 |
| Total header size | 256 KB |
| Body text analyzed | 200,000 characters; later links are missed |
| Parsing time | 10 seconds |

A message over the size, header or time limit is rejected. Depth and part limits produce a result marked partial that says which limit was reached.

## Reporting results honestly

- **Unknown**, **unavailable** and **failed** are different results, and none of them means safe.
- SPF, DKIM and DMARC values taken from `Authentication-Results` are claims made by whichever server wrote the header, and an attacker can forge the header. Label them "reported by header". Use "verified" only if PhishTrace performs the check itself.
- A risk score must show the rules and evidence behind it.

## Test data

Use only synthetic, sanitized messages with reserved names and addresses: `example.com`, `.test`, `192.0.2.0/24`, `2001:db8::/32`. Git ignores all `.eml`, `.msg` and `.mbox` files except `.eml` fixtures in `backend/tests/fixtures/`. Never put a real email there.

## Out of scope

- Protection from other software or users already running on the analyst's computer
- Encryption at rest; use BitLocker
- Multi-user access and authentication; the application must not be exposed to a network
- Dynamic analysis or sandbox detonation

## Controls added in version 2

| Area | Control |
| --- | --- |
| PDF, Office, images | Bounded decompression, stream, pixel and link limits; nothing rendered or executed |
| Outlook .msg | Parsed in the isolated child process with size and attachment limits |
| Deletion | Explicit confirmation and reason; audit entry keeps case number and hash |
| Splunk | HTTPS only, TLS verified, no redirects, server-side token, identifiers excluded |
| Database upgrade | Additive migration with a backup first |

## Review of 2026-12-22 and residual risks

A search of the source found no shell or subprocess execution, `eval`, pickle, disabled TLS verification, wildcard bind or raw HTML rendering. SQL uses parameters; interpolated parts are internal constants.

- Pillow 13.0.0 has advisory CVE-2026-137940 (a crash in `ImageMath` divide or modulo), with no fixed version listed. PhishTrace does not use `ImageMath` and opens no TIFF files.
- Image and QR decoding uses native libraries on attacker data. Keep them updated.
- No authentication: any local user or program can reach the services and read or delete cases.
- Data, including the database backup, is not encrypted. The backup is not removed when a case is deleted.
- The audit log does not resist someone editing the database file.
