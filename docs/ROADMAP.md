# Roadmap

## Completed portfolio scope

- Upload, analyze, risk verdict, graphical breakdown, detailed findings and recommendations.
- Optional advanced features: threat intelligence, investigation and case management, reports, MITRE ATT&CK mappings and playbooks, and Splunk export (not verified against a live server).

The scope is final. Releases after 3.0.0 are maintenance. What is unverified is listed in [PROGRESS.md](PROGRESS.md).

## Optional future research

None of this is started or committed to.

- Rule calibration on a labelled corpus split into development and validation parts.
- Fresh evaluation on modern mail (see [PARSER_DIAGNOSTICS.md](PARSER_DIAGNOSTICS.md)).
- A live Splunk test.
- Parser fuzzing and load tests.
- Public Suffix List for domain comparison.
- Local SPF, DKIM and DMARC verification.
- Authentication and encryption at rest, needed before any shared use.
