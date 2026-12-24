# Architecture

## System overview

```mermaid
flowchart LR
    B[Browser<br/>React UI] -->|/api, same origin| V[Vite dev server<br/>127.0.0.1:5173]
    V -->|proxy| A[FastAPI<br/>127.0.0.1:8000]
    A --> E[(Evidence files)]
    A --> D[(SQLite)]
    A -.->|analyst-initiated only| T[Threat intelligence APIs]
```

Everything runs on the analyst's computer. The only outbound traffic is threat intelligence lookups that the analyst confirms.

## Modules

| Part | Responsibility |
| --- | --- |
| `main.py`, `security.py` | App factory, host check, CORS, Origin check, body limit, security headers |
| `api/` | Thin HTTP routes |
| `cases.py` | Case workflow, timeline, rescoring; the only module combining the others |
| `ingestion.py` | Limits, MIME walk, child-process isolation |
| `headers.py` | Addresses, Received chain, reported authentication, sender mismatches |
| `content.py` | Static URL, HTML and attachment analysis |
| `iocs.py` | Extraction, normalization, deduplication, defanging |
| `scoring.py` | Rule points, category caps, verdict, confidence, gaps |
| `enrichment.py` | Provider adapters and the host allowlist |
| `storage.py` | SQLite schema, write-once evidence |
| `reports.py` | PDF and JSON export |
| `frontend/src/` | Dashboard, case workspace, indicator explorer, settings |
| `frontend/dev-server.ts` | Port validation, `/api` proxy, Content Security Policy |

### Health check states

| State | Meaning |
| --- | --- |
| Checking | No result yet |
| Connected | Valid response from a PhishTrace backend |
| Unavailable | No answer: not running, unreachable or timed out |
| Failed | Something answered, but with an error or an unexpected response |

Analysis and lookup results keep the same separation.

## Data flow

```mermaid
flowchart TD
    U[Upload .eml, .msg or pasted source] --> H[SHA-256, duplicate check] --> P[Parse in a child process, within limits]
    P --> E[Store original, read-only]
    P --> HA[Header analysis]
    P --> CA[URL, HTML, attachment analysis]
    HA --> I[IOC extraction]
    CA --> I
    HA --> S[Scoring]
    CA --> S
    I --> EN[Lookup, if the analyst confirms]
    EN --> S
    S --> C[Case and timeline] --> R[Report]
```

The original is written once and never changed. A message that cannot be parsed is rejected and not stored.

## Storage

SQLite, schema version 2. `cases` (analysis, assessment, checklist), `indicators` (per-case links for correlation), `assessment_history`, `enrichments` and `enrichment_history`, `splunk_exports`, `notes`, `timeline` and `audit` (append-only by trigger; rows leave only through audited case deletion), `settings`. Upgrades are additive and back the database up first.

## Added modules

| Part | Responsibility |
| --- | --- |
| `msg.py`, `documents.py` | Outlook messages; bounded PDF, Office and image extraction |
| `rulebook.py` | Rule descriptions and next steps |
| `graph.py`, `mitre.py`, `playbooks.py` | Evidence graph, technique mappings, investigation checklists |
| `splunk.py` | Optional, explicit event export |

## Lookups and scoring

Outbound requests come only from `enrichment.py` (fixed host list) and `splunk.py` (one configured HTTPS URL). Lookup results and gaps are described in THREAT_INTELLIGENCE.md, scoring in DETECTION_ENGINE.md.

## Configuration

The root `.env` holds ports, the data folder, provider keys and Splunk settings. `vite.config.ts` reads only the two port values.
