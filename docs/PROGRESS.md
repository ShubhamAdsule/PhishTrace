# Progress

Last updated 2026-12-24. Nothing has been committed or pushed. Test results are in TESTING.md.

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
| PT-14 testing | Windows checks passed (2026-12-23); real-world validation pending |
| PT-15 documentation | Done |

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
