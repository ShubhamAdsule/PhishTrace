# Testing

Windows: `powershell -ExecutionPolicy Bypass -File .\scripts\test.ps1`

## Version 3.0.1 Windows verification (2026-12-25, confirmed by the project owner)

| Check | Result |
| --- | --- |
| All eight checks | Passed |
| Backend tests | 115 passed |
| Frontend tests | 22 passed |
| Synthetic benchmarks | Reproduced without changes |

The real-world benchmark was not part of this run.

## Version 3.0.0 Windows verification (2026-12-25, reported by the project owner)

| Check | Result |
| --- | --- |
| All eight checks | Passed |
| Backend tests | 115 passed |
| Frontend tests | 22 passed |
| Synthetic benchmarks | Reproduced |

The real-world benchmark ([REAL_WORLD_BENCHMARK.md](REAL_WORLD_BENCHMARK.md)) was run on Linux only.

## V2.6 Windows verification (2026-12-23, reported by the project owner)

| Check | Result |
| --- | --- |
| All eight checks | Passed |
| Backend tests | 96 passed |
| Frontend tests | 19 passed |
| Original and holdout benchmarks | Reproduced |
| Scoring engine in the running application | 3.0 confirmed |
| Intelligence providers | Seven returned live responses |
| Splunk live verification | Pending |

Live provider responses show connectivity, not detection accuracy. Reproducing the benchmarks shows the same results on synthetic messages, not performance on real mail. Figures and limits are in [DETECTION_BENCHMARK.md](DETECTION_BENCHMARK.md).

## Earlier run (2026-12-22, Linux)

| Check | Result |
| --- | --- |
| Ruff lint and format, mypy strict | Pass |
| Pytest | 51 passed |
| ESLint (no warnings), TypeScript strict | Pass |
| Vitest | 17 passed |
| Production build | Pass |
| npm audit | 0 vulnerabilities |
| pip-audit on requirements.lock | 1 advisory, see SECURITY.md |
| Chrome walkthrough at 390 and 1440 px in both themes, plus 1024 px overflow checks: intake queue, paste, workspace sections, graph, playbook, exports, deletion | Pass after fixing a 1024 px table overflow; no console errors; requests to 127.0.0.1 only |

Also checked: a version 1 database migrated with its scores, statuses, tag and note preserved.

## V2.1 run (2026-12-23, Linux)
Pytest 52 passed, Vitest 19 passed, lint, type checks and production build clean. Chrome walkthrough with the three synthetic samples at 390, 768, 1024, 1280, 1366, 1440 and 1920 px in both themes: no page overflow, no console errors, local requests only; filters, graph export, ATT&CK, playbook and report downloads worked.

## Not done
- No live Splunk verification.
- No representative validation of detection accuracy: only two narrow public sources, on Linux.
- No fuzzing, no load test, no screen reader or cross-browser test.
