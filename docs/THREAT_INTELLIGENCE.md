# Threat intelligence

Lookups are optional. Nothing is sent until you confirm the exact indicators and destination. Only indicators are sent, never messages or files.

| Provider | Looks up | Destination | Key variable |
| --- | --- | --- | --- |
| VirusTotal | domain, IP, URL, hashes | www.virustotal.com | PHISHTRACE_VIRUSTOTAL_API_KEY |
| AbuseIPDB | IP | api.abuseipdb.com | PHISHTRACE_ABUSEIPDB_API_KEY |
| URLhaus | URL, domain, IPv4, MD5, SHA-256 | urlhaus-api.abuse.ch | PHISHTRACE_URLHAUS_AUTH_KEY |
| PhishTank | URL | checkurl.phishtank.com | PHISHTRACE_PHISHTANK_APP_KEY (optional) |
| RDAP | domain registration and age (.com, .net, .org only) | rdap.verisign.com, rdap.publicinterestregistry.org | none |
| DNS | A, AAAA, MX | cloudflare-dns.com | none |
| ASN | IP network and country (Team Cymru records) | cloudflare-dns.com | none |

- A domain registered less than 30 days ago is reported as suspicious.
- Completed results are cached for 24 hours unless you force a refresh.
- Bulk lookup is limited to 10 indicators.
- Results are kept apart: malicious, suspicious, no detections, not found, not checked, missing credentials, rate limited, unavailable, failed. None of the last six means safe.
- A failed retry does not replace an earlier completed result.
- Settings can switch providers off and test reachability with a harmless public value.

**Live connectivity (Windows, 23 December 2026, reported by the project owner):** seven intelligence providers returned live responses. This shows that requests reached the providers and got answers. It does not show that the answers are correct, that every indicator type and error path works against the live service, or that detection is accurate. Automated tests use simulated replies. Check each provider's current terms, limits and endpoint behaviour before relying on them; free tiers can forbid commercial use.

Splunk export has not been verified against a live server.
