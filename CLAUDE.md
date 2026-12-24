# PhishTrace development instructions

Local-first phishing investigation platform for SOC L1 analysts. Windows, no Docker.

## Workflow rules

- Read this file and `docs/PROGRESS.md` first.
- Do not commit without approval. Never push to a remote.
- Never delete or reset the data folder or database; migrations are additive.
- Never report a check as passing unless it was run. Say where it was run if that was not the user's Windows machine.
- Do not install global packages or touch anything outside this repository.
- Update `docs/PROGRESS.md` at the end of each module.

## Commands

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup.ps1   # install
powershell -ExecutionPolicy Bypass -File .\scripts\dev.ps1     # run both services
powershell -ExecutionPolicy Bypass -File .\scripts\test.ps1    # all checks
```

Single checks: from `backend`, `.\.venv\Scripts\python.exe -m pytest` (or `ruff check .`, `mypy`). From `frontend`, `npm.cmd run test` (or `lint`, `typecheck`, `build`).

## Layout

- `backend/phishtrace/`: `main.py` (app factory), `security.py` (Origin, size, headers), `config.py`, `api/` (routes)
- Analysis: `ingestion.py`, `headers.py`, `content.py`, `iocs.py` (pure functions, no I/O)
- `scoring.py` (rules and points), `enrichment.py` and `splunk.py` (the only outbound network code)
- `cases.py` (service layer), `storage.py` (SQLite, evidence files), `reports.py`, `samples.py`
- `frontend/src/`: `api/` (client and types), `pages/`, `components/`, `hooks.ts` (loading, hash routing)
- `frontend/dev-server.ts`: port parsing and API proxy, used only by `vite.config.ts`
- `docs/`: architecture, roadmap, security, progress

## Architectural decisions

1. **Loopback only.** The host is a constant, not a setting, because there is no authentication.
2. **The browser calls `/api` on its own origin; Vite proxies to the backend.** CORS still allows exactly one origin, for direct calls.
3. **The proxy returns 503 when the backend is down.** This keeps "unavailable" distinct from "failed".
4. **Root `.env` is read by the backend and by Vite's config in Node.** It is outside Vite's `envDir`, so it cannot reach the browser bundle. Do not create `VITE_*` variables for anything secret.
5. **FastAPI's `/docs` and `/redoc` are disabled** because they load scripts from a CDN. Use `/api/openapi.json`.
6. **TypeScript stays on 6.0.x** until `typescript-eslint` supports 7.
7. **Python lockfiles are universal and hash-pinned**, so one file works on Windows and Linux.
8. **Uploads are a raw request body** with the file name in `X-Filename`. No multipart parser.
9. **Parsing runs in a child process** so it can be killed on timeout.
10. **State-changing requests require the exact frontend Origin** (`security.py`).
11. **The score is computed from stored findings plus lookups.** Change `RULE_VERSION` when rules change.
12. **Analysis is stored as JSON per case.** Changing `models.Analysis` needs a default or a migration.
13. **Hash routing and no UI library**, to avoid dependencies.

## Coding standards

- Python: full type annotations, `mypy --strict`, Ruff. Pydantic models at every API boundary.
- TypeScript: strict mode, no `any`. Parse responses as `unknown`. `api/client.ts` checks the top-level shape of our own API and trusts Pydantic for nested fields; keep `api/types.ts` in step with `models.py`.
- Keep route handlers thin; put analysis logic in pure functions that can be tested without HTTP.
- Add a dependency only when the standard library or an existing dependency will not do. Record the reason in the module's PROGRESS entry.
- Test behavior, including hostile and malformed input, not implementation details.
- `scripts/*.ps1` must work in Windows PowerShell 5.1 and stay ASCII-only.

## Security requirements

Full version: `docs/SECURITY.md`. Never break these:

- All email content, HTML, URLs, filenames and attachments are hostile input.
- Never execute attachments or scripts, visit extracted URLs, or load remote email resources.
- Never render email HTML as HTML. `dangerouslySetInnerHTML`, `innerHTML` and `srcdoc` are lint errors.
- Never modify original evidence. Hash it with SHA-256 on intake.
- Put explicit limits on size, nesting, counts and time for every parser.
- Never use an email-supplied filename as a path.
- API keys live only in the backend environment. Never log them or return them.
- Send nothing to an external service without an explicit analyst action. Never send whole emails or attachments automatically.
- Report `unknown`, `unavailable` and `failed` as different results. None of them means "clean".
- SPF, DKIM and DMARC values read from headers are "reported by header", not "verified".
- Every risk score point must cite its evidence.
- Test data must be synthetic and use reserved names (`example.com`, `.test`, `192.0.2.0/24`).

## Dependency updates

From `backend`, after editing `pyproject.toml` (requires `uv`, for maintainers only):

```powershell
uv pip compile pyproject.toml --universal --python-version 3.13 --generate-hashes --no-header -o requirements.lock
uv pip compile pyproject.toml --group dev -c requirements.lock --universal --python-version 3.13 --generate-hashes --no-header -o requirements-dev.lock
```

Frontend: `npm.cmd install <package>` from `frontend`, then keep `package-lock.json`.

## Token optimization

- Start with this file and `docs/PROGRESS.md`. Read other docs only when the task needs them.
- Open only the files the task touches. Do not rescan the whole repository.
- Never read lockfiles, `node_modules`, `.venv` or `dist`.
- While working, run the narrowest check that covers the change. Run `test.ps1` once at the end.
- Edit files in place rather than rewriting them. Keep completion reports short.
