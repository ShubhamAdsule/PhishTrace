# Final handover (V2.6, 2026-12-23)

## Status
Release candidate for local, single-analyst use. **Not verified as production ready.**

### Windows verification, 23 December 2026 (reported by the project owner)
- 96 backend and 19 frontend tests passed; all eight checks passed.
- Original and holdout benchmarks reproduced.
- Scoring engine 3.0 confirmed in the running application.
- Seven intelligence providers returned live responses. This shows they were reachable and answered,
  not that their assessments are accurate.
- Splunk live verification is still pending.

## Architecture and stack
- Backend: Python 3.13, FastAPI, Uvicorn, Pydantic, SQLite, olefile, Pillow, zxing-cpp, ReportLab, certifi.
- Frontend: React and TypeScript, Vite, Tailwind, Vitest. Node 24.15 or newer.
- Both services bind to `127.0.0.1`. Vite proxies `/api` to the backend.
- Flow: upload, isolated parsing process (`ingestion.py`), header, content and combination findings,
  scoring (`scoring.py`), case storage (`cases.py`, `storage.py`). Lookups run only on request.
- Data: `data/phishtrace.db` and `data/evidence/<sha256>.eml`.
- Detail: `ARCHITECTURE.md`, `DETECTION_ENGINE.md`.

## Completed
Ingestion (.eml, .msg), header and authentication analysis, static URL, HTML and attachment
inspection, indicators, optional threat intelligence, explainable scoring 3.0, case management,
correlation graph, ATT&CK mapping, playbooks, PDF, JSON and CSV reports, optional Splunk export,
analyst interface, offline detection benchmark.

## Security protections
- Email HTML is shown as text, never rendered. Links are not fetched or clickable.
- Parsing limits on size, headers, depth, parts, time and decompression. Attachments are never run.
- Host and Origin checks, narrow CORS, restrictive security headers, request logging off.
- Lookups need explicit confirmation, go to a fixed host list, verify TLS, refuse redirects and time out.
- API keys stay in the backend. CSV formula cells are neutralised. Exports are defanged by default.
- Evidence is named by SHA-256 and checked before export. Audit, notes and timeline are append-only.
- `.env`, databases, evidence, logs, virtual environments and `node_modules` are Git ignored.

### Fixed in V2.6 (`tests/test_release_hardening.py`)
1. An invalid port setting printed API keys and the Splunk token in the startup error. If that ever
   happened and the output was saved or shared, rotate those keys.
2. A Splunk URL with a password and no user name was accepted and returned by the settings API.
3. Deleted case content stayed readable inside the database file. `secure_delete` is now on.
   It does not clean content deleted before this version.

## Known limitations and risks
- No authentication or multi-user access. Never expose it to a network.
- Database, evidence, backups and exports are not encrypted.
- Deleting a case does not remove it from migration backups, your own backups or downloaded reports.
- The audit log does not resist direct editing of the database file.
- Lookups send the whole indicator. A URL can contain addresses or tokens; check before confirming.
- Pillow 13.0.0 advisory recorded in `SECURITY.md`. Dependency audits were not re-run in V2.6.
- The V2.6 review was targeted, not a penetration test.

## Detection benchmark
| Set | Threshold | Precision | Recall | F1 | False positives |
|---|---|---|---|---|---|
| Original | 35 | 1.000 | 0.900 | 0.947 | 0 |
| Original | 65 | 1.000 | 0.250 | 0.400 | 0 |
| Holdout | 35 | 0.944 | 0.850 | 0.895 | 1 |
| Holdout | 65 | 1.000 | 0.050 | 0.095 | 0 |

40 labelled synthetic messages per set, one author for messages and rules, English wording. Rules
were designed against the original set. These figures do not estimate real-world accuracy.
Holdout precision is below the 95% engineering target.

## Windows
From `D:\Projects\PhishTrace` in PowerShell:

| Task | Command |
|---|---|
| Setup (first time, or after lockfile changes) | `.\scripts\setup.ps1` |
| All checks | `.\scripts\test.ps1` |
| Benchmark | `.\scripts\benchmark.ps1` |
| Start | `.\scripts\dev.ps1`, then open `http://127.0.0.1:5173` |
| Stop | Ctrl+C in that window |

Verified on 23 December 2026: 96 backend and 19 frontend tests. Put keys only in `.env` (see `.env.example`).

## Backup and recovery
Stop the app first. Back up to a folder outside the repository:

    Copy-Item D:\Projects\PhishTrace\data D:\PhishTraceBackups\data-$(Get-Date -Format yyyyMMdd-HHmm) -Recurse

To restore: stop the app, rename the current `data` folder (keep it), copy the backup to `data`,
start the app and run the integrity check on a few cases. Back up `.env` separately and securely.

## Remaining work
1. **High:** back up `data`; confirm existing cases open in the running application.
2. **High:** review verdicts on sanitized mail of your own, especially false positives.
3. Medium: analyze the sender and headers of attached emails; detect callback scams.
4. Medium: improve recall at threshold 65, measured on new messages not used for design.
5. Medium: run `npm audit` and `pip-audit`.
6. Low: encryption at rest, a backup script, archive listing for RAR and 7z.
7. Deferred: Splunk verification against a real collector. The interface is frozen.

## Instructions for the next coding agent
1. Read this file, then `ARCHITECTURE.md`, `DETECTION_ENGINE.md`, `SECURITY.md`, `TESTING.md`.
2. Do not read or change `.env` or real data in `data/`. Use synthetic messages with reserved domains.
3. No live lookups, commits or pushes without the owner's approval. No UI redesign.
4. From `backend`: `ruff check .`, `ruff format --check .`, `mypy`, `pytest`, `python -m benchmark`
   (use `.venv\Scripts\python -m ...`). From `frontend`: `npm run lint`, `typecheck`, `test`, `build`.
5. Scoring changes: bump `RULE_VERSION`, keep earlier versions reproducible, and add new rule IDs
   without changing what stored findings mean.
6. Never edit `benchmark/corpus.py` or `holdout.py` to improve a score. The holdout has now been seen,
   so write a fresh one before further tuning. Record a new baseline (`--save`) only for an intended change.
7. Schema changes need an additive migration with a backup first.
8. Report only checks that were actually run, and state the platform.
