# Handover (historical, version 2.0)

> **Superseded** by [FINAL_HANDOVER.md](FINAL_HANDOVER.md). The text below is kept as history and its verification status is out of date.

## State
Features for ingestion, analysis, scoring, case management, correlation, graph, ATT&CK, playbooks, reports, optional Splunk export and the redesigned interface are implemented and pass the checks in TESTING.md on Linux. It is a release candidate for local, single-analyst use, not a verified release.

## Before relying on it
1. Back up the `data` folder.
2. Run `scripts\setup.ps1` (new dependencies), then `scripts\test.ps1`, on Windows.
3. Start it and confirm your existing cases are listed. The first start upgrades the database and keeps a copy, `phishtrace.v1.backup.db`.
4. Try one live lookup per provider you use.
5. Review verdicts on a sanitized set of your own mail.

## Rolling back
Stop the services, restore your backup of the `data` folder and use the previous code.

## Maintenance
Change `RULE_VERSION` when rules change. Add a migration in `storage.py` for schema changes; never drop data. Re-run `npm audit` and `pip-audit` periodically.
