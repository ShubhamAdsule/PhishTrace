# Progress

Last updated 2026-12-25. Version 3.0.0 is released (tag `v3.0.0`); 3.0.1 is a maintenance release
of the same scope. The portfolio scope is complete. Test results are in [TESTING.md](TESTING.md).

| Area | Status |
| --- | --- |
| M00 to M09 foundation and interface redesign | Done |
| PT-01 ingestion (.eml, .msg, paste, queue) | Done |
| PT-02 header and sender analysis | Done |
| PT-03 URL, HTML, attachment, PDF, Office, QR | Done, static only |
| PT-04 intelligence providers | Done; seven providers returned live responses (2026-12-23); accuracy not validated |
| PT-05 scoring (now 3.0) | Done; weights uncalibrated |
| PT-06 case management | Done |
| PT-07 correlation | Done |
| PT-08 evidence graph | Done |
| PT-09 ATT&CK and playbooks | Done |
| PT-10 interface | Done; breadcrumbs only on the case page |
| PT-11 reports and exports | Done |
| PT-12 Splunk | Done; live server unverified |
| PT-13 security review | Self-review only, no independent assessment |
| PT-14 testing | Windows checks passed (2026-12-25); real-world validation limited, see REAL_WORLD_BENCHMARK.md |
| PT-15 documentation | Done |

## History

> The sections below are a historical record, written at the time. Their test counts, status and
> next steps describe that stage, not the current release.

## V2.1 refinement (2026-12-23)

Started from a Windows run of version 2 (51 backend and 17 frontend tests passing with a custom pytest temporary folder) and three synthetic cases.

- Dashboard and case list: compact table with a case number column; records stack only when the table's container is under 44rem. Daily chart includes days with no case.
- Case page: compact summary, findings grouped by category with expand and collapse, nominal and applied points, one combined checks and coverage panel, previous and next section buttons, warning for potentially executable attachments.
- Checks with nothing to look at now read "Not applicable", not "Unavailable".
- Starting priority for new cases: high for a likely phishing score or a potentially executable attachment, low when no strong indicators, otherwise medium. Existing priorities are not changed.
- Scoring weights and coverage arithmetic are unchanged.
- Settings are split into seven tabs. `scripts/test.ps1` gives pytest its own temporary folder and removes it afterwards.

Checked on Linux, not Windows: see TESTING.md. The new `test.ps1` has not been run.

## V2.2: accessibility, graph usability and coverage transparency

Done: collapsible sidebar, section headings, collapsible panels, graph rework, two coverage metrics
(UI, API, PDF and JSON), tests in `backend/tests/test_coverage.py`.

Verified on Linux with synthetic data: ruff, mypy, 60 backend tests, ESLint, tsc, 19 frontend tests,
production build, Chrome at 390 to 1920 px in both themes. No live lookups.

Header overlap: the header is sticky and 56 px tall; the sidebar stays below it (72 px) while
scrolling. Content passing under the header is normal scrolling, so positioning was not changed.

Limits: not run on Windows; screen readers and other browsers untested; fullscreen does not trap
keyboard focus; the Splunk event has the new analysis coverage but no enrichment figure; at 390 px
the graph needs panning.

## V2.3: investigation layout and readability

Frontend only. Verified on Linux with the synthetic lure case: ESLint, tsc, 19 tests, build, and
Chrome at 390 to 1920 px in both themes. Overview page height at 1366 px fell from 3414 to 1073 px.
Not run on Windows; screen readers and other browsers untested.

## V2.4: detection benchmark

Baseline recorded in `docs/DETECTION_BENCHMARK.md`: at threshold 35, recall 0.40 with no false
positives on 20 legitimate messages; at 65, recall 0.15. Weights unchanged. Next: try the listed
rule changes one at a time and validate them on new messages.

## V2.6: Windows verification (2026-12-23)

Reported by the project owner: all eight checks, 96 backend and 19 frontend tests passed; original and
holdout benchmarks reproduced; scoring 3.0 confirmed in the running application; seven intelligence
providers returned live responses (connectivity only, not detection accuracy). This supersedes the
"not run on Windows" notes in earlier sections.

Still open: Splunk live verification, real-world validation on sanitized mail, and the limitations in
FINAL_HANDOVER.md.

## V2.7: real-world detection validation (2026-12-24)

Added `benchmark.corpora` and `benchmark.realworld`, with 5 tests. No rule, weight or threshold
changes. On 209 honeypot phishing and 210 legitimate messages from 2002: recall 0.38 at threshold 35
and 0.05 at 65; false-positive rate 0.13 and 0.005. Limits and method: REAL_WORLD_BENCHMARK.md.
Verified on Linux only: ruff, mypy, 101 backend tests, both synthetic benchmarks unchanged. Frontend
untouched and not re-run.

## V2.8A: parser diagnostics (2026-12-24)

Fixed raw 8-bit header decoding, sender recovery from a malformed From and a garbage-address case,
with synthetic regression tests. No rule, weight, threshold or limit changes. Real-mail recall 0.397
at 35 (was 0.383); synthetic benchmarks unchanged. Verified on Linux only: ruff, mypy, 115 backend
tests. Frontend untouched. Details and split plan: PARSER_DIAGNOSTICS.md.

## Simplified analysis workflow (2026-12-24)

Upload is now the start page (Dashboard moved to `#/dashboard`). A case opens on a results view:
verdict, score in points with thresholds, points by category, what was checked, recommendations,
findings, lookups and limits. The investigation workspace is behind "Advanced investigation".
Frontend only: no backend, scoring, rule or dependency changes. Verified on Linux only: ESLint,
TypeScript, 22 frontend tests, build, ruff, mypy, 115 backend tests, browser check at 1280 and 390 px
with synthetic data. Not yet run on Windows.

## Release preparation (2026-12-25)

Windows verification reported by the project owner: 115 backend and 22 frontend tests, all eight checks, both synthetic benchmarks reproduced. This supersedes the "not run on Windows"
notes above, except for the real-world benchmark, which has only run on Linux. Documentation and
`.gitignore` were updated for publication; no application changes.

## Maintenance 3.0.1 (2026-12-25)

Documentation aligned with the final scope and versions set to 3.0.1. No feature, design, rule,
threshold, scoring or dependency changes.
The project owner confirmed Windows verification: all eight checks, 115 backend and 22 frontend
tests passed, and the synthetic benchmarks reproduced without changes.
