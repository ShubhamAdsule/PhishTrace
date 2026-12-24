# Changelog

## 3.0.1 (2026-12-25, maintenance)

- Documentation aligned with the final scope: core analysis first, advanced features optional.
- Application and package version set to 3.0.1. Detection rules (3.0), database schema and report format are unchanged.
- Portable example paths; internal agent instructions removed from public documentation.
- Removed the separate Splunk guide and an outdated screenshot. The Splunk export itself is unchanged.
- Verified on Windows (25 December 2026): all eight checks, 115 backend and 22 frontend tests, synthetic benchmarks reproduced without changes.

## 3.0.0 (2026-12-25)

- Simpler workflow: upload, analyze, then one results page with verdict, risk breakdown, findings and recommendations. Advanced investigation is one click away; the dashboard moved in the navigation. Scoring is unchanged.
- Fixed: non-ASCII characters lost from raw 8-bit headers, and missing sender for some malformed From headers.
- Offline benchmark tooling for labelled public mail. Real-world recall is low; see `docs/REAL_WORLD_BENCHMARK.md`.
- Verified on Windows (25 December 2026): all eight checks, 115 backend and 22 frontend tests, synthetic benchmarks reproduced.

Versions 2.0.0 to 2.5.0 below were internal milestones that were not tagged or released separately.

## 2.6.0

- Security: settings errors no longer print secrets; Splunk URLs carrying credentials are refused; deleted case content is overwritten in the database. See `docs/FINAL_HANDOVER.md`.
- Verified on Windows (23 December 2026): all eight checks, 96 backend and 19 frontend tests, both benchmarks, scoring 3.0 in the running application, live responses from seven intelligence providers. Splunk live verification is pending.

## 2.5.0 (internal milestone)

- Scoring rules 3.0: combination rules for credential lures, borrowed domain names, payment fraud, disguised links and risky attachments. Weights and thresholds of earlier rules are unchanged; version 2.0 still reproduces. Re-analyze a case to apply the new rules.

## 2.4.0 (internal milestone)

- Offline detection benchmark over 50 synthetic messages (`python -m benchmark`). Scoring is unchanged; see `docs/DETECTION_BENCHMARK.md`.
- Fixed: benchmark attachments are now byte-identical on Windows and Linux.

## 2.3.0 (internal milestone)

- Cases collapse the main sidebar to an icon rail; section navigation can be hidden. Focus mode hides both (Escape leaves).
- Overview: coverage cards, five key findings, all findings by collapsible category, shortened hashes with copy.

## 2.2.0 (internal milestone)

- Investigation navigation: collapsible groups with icons; the choice is remembered.
- Titled panels in the workspace can be folded away.
- Graph: left-to-right layout, type icons, stronger lines, fullscreen, filter chips, full value on hover or focus.
- Analysis coverage no longer counts threat intelligence. IOC enrichment coverage is reported separately in the workspace and reports. Risk score, verdict and confidence rules are unchanged.

## 2.1.0 (internal milestone)

- Compact dashboard and case tables, grouped findings, combined checks and coverage, settings tabs.
- Executable attachment warning; revised starting priority for new cases.
- `test.ps1` uses its own pytest temporary folder.

## 2.0.0 (internal milestone)

### Added
- Outlook `.msg`, multi-file queue, pasted source and headers-only intake.
- More sender, routing, URL, HTML and attachment rules; PDF, Office and QR inspection.
- RDAP, DNS/MX and ASN lookups; bulk lookup; provider tests.
- Scoring 2.0 with confidence, coverage, rule explanations and assessment history.
- Case statuses, assignment, category, checklist, pagination, deletion, retention flags, audit log.
- Indicator correlation, evidence graph, ATT&CK mappings, playbooks.
- CSV export, defanged JSON, optional Splunk export.
- Light theme, density setting, global search.

### Changed
- Database schema 2 (additive; a backup is written first).
- JSON reports are defanged unless exact values are requested.
- New dependencies: olefile, zxing-cpp, pillow (now at least 13).
