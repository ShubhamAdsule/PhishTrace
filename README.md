# PhishTrace

A local-first phishing investigation platform for SOC Analyst L1 workflows. It is designed to take a suspicious email from intake to report: parse it safely, analyze headers and authentication results, extract IOCs, score risk with visible evidence, and manage the case.

**Status:** release candidate for local, single-analyst use. All checks passed on Windows on 23 December 2026 and seven intelligence providers returned live responses; live Splunk export is unverified. Not verified as production ready. See [docs/FINAL_HANDOVER.md](docs/FINAL_HANDOVER.md).

![Dashboard with synthetic data](docs/images/dashboard.png)

## Features

- `.eml`, `.msg` and pasted-source intake with SHA-256 evidence handling
- Static analysis of headers, links, HTML, attachments, PDFs, Office files and QR codes
- Explainable risk score with separate confidence and coverage
- Case workflow, indicator correlation, evidence graph, ATT&CK mappings, playbooks
- Optional, confirmed threat intelligence lookups and Splunk export
- PDF, JSON and CSV reports

## Stack

| Layer | Technology |
| --- | --- |
| Frontend | React, TypeScript (strict), Vite, Tailwind CSS |
| Backend | Python, FastAPI, Pydantic |
| Database | SQLite, plus read-only evidence files |
| Tests | Vitest, Pytest |

## Requirements

- Windows 10 or 11
- Node.js 24.15 or newer
- Python 3.13
- Git

Everything else is installed inside the project folder. Docker and global packages are not needed.

## Install

From the repository root, in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1
```

This creates `backend\.venv`, installs both sets of dependencies from their lockfiles, and creates `.env` from `.env.example` if it does not exist. `-ExecutionPolicy Bypass` applies to that one command and does not change your system policy.

## Start

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1
```

Open <http://127.0.0.1:5173>. Use that exact address: changes made from `localhost` are rejected. The sidebar shows **Connected** when the backend is reachable. Press Ctrl+C to stop both services.

To run them in separate terminals instead:

```powershell
# Terminal 1
cd backend
.\.venv\Scripts\python.exe -m phishtrace

# Terminal 2
cd frontend
npm.cmd run dev
```

| Service | Address |
| --- | --- |
| Frontend | <http://127.0.0.1:5173> |
| Health endpoint | <http://127.0.0.1:8000/api/health> |
| OpenAPI schema | <http://127.0.0.1:8000/api/openapi.json> |

## Investigate an email

Open **New investigation**, add a message or load a synthetic sample, and start at the case Overview. See the [user guide](docs/USER_GUIDE.md).

![Case overview](docs/images/case.png)
![Evidence graph](docs/images/graph.png)

## Test

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\test.ps1
```

This runs linting, formatting, type checks, tests and the production frontend build, then prints a summary.

## Configuration

Edit `.env` in the repository root. It is ignored by Git.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PHISHTRACE_BACKEND_PORT` | `8000` | API port |
| `PHISHTRACE_FRONTEND_PORT` | `5173` | Frontend port; also determines the allowed origin |
| `PHISHTRACE_DATA_DIR` | `data` in the repository | Database and uploaded evidence |
| `PHISHTRACE_VIRUSTOTAL_API_KEY` | empty | Enables VirusTotal lookups |
| `PHISHTRACE_ABUSEIPDB_API_KEY` | empty | Enables AbuseIPDB lookups |
| `PHISHTRACE_URLHAUS_AUTH_KEY` | empty | Enables URLhaus lookups |
| `PHISHTRACE_PHISHTANK_APP_KEY` | empty | Optional; raises PhishTank's rate limit |

Splunk variables are listed in [docs/SPLUNK_INTEGRATION.md](docs/SPLUNK_INTEGRATION.md).

Restart the backend after editing `.env`. Check each provider's terms before using a free key for work; they can restrict commercial use. An existing `.env` is not overwritten by setup, so copy new variables from `.env.example`.

## Troubleshooting

- **"Port ... is already in use"**: stop the other process, or change the port in `.env`.
- **Status shows Unavailable**: the backend is not running. The page reconnects by itself within about 10 seconds of the backend starting.
- **Status shows Failed**: something answered on the backend port, but it was not a healthy PhishTrace API. The page shows the reason.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/ROADMAP.md)
- [Security](docs/SECURITY.md)
- [Progress](docs/PROGRESS.md)
- [User guide](docs/USER_GUIDE.md)
- [Detection engine](docs/DETECTION_ENGINE.md)
- [Threat intelligence](docs/THREAT_INTELLIGENCE.md)
- [Splunk](docs/SPLUNK_INTEGRATION.md)
- [Testing](docs/TESTING.md)
- [Final handover](docs/FINAL_HANDOVER.md)
- [Changelog](CHANGELOG.md)
- [Development instructions](CLAUDE.md)

## Limitations

Single user, no authentication, no encryption at rest (use BitLocker). Header authentication results are not verified. Analysis is static; there is no sandbox. Rule weights are not calibrated on real mail.
