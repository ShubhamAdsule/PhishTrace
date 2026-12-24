# Splunk integration (optional)

Sends one summary event per case to a Splunk HTTP Event Collector. **Not tested against a real Splunk server**; tests use a simulated collector.

## Configure

Set in `.env`, then restart the backend:

```
PHISHTRACE_SPLUNK_HEC_URL=https://splunk.example.internal:8088
PHISHTRACE_SPLUNK_HEC_TOKEN=<token>
PHISHTRACE_SPLUNK_INDEX=phishing
PHISHTRACE_SPLUNK_SOURCETYPE=phishtrace:case
PHISHTRACE_SPLUNK_CA_FILE=D:\certs\splunk-ca.pem
```

The URL must be HTTPS. Certificates are always verified, redirects are not followed, and the destination cannot be changed from the browser.

- Test: Settings, "Send a test event" (carries no case data).
- Export: open a case, Reports, send to Splunk. Delivery status is recorded. Identical content is not delivered twice. Failures are not retried automatically.

## Event fields

event_type, case_id, created_at, updated_at, status, priority, category, verdict, analyst_override, risk_score, rule_version, confidence, coverage, rules, techniques, indicators (public domains, URLs, IPs and SHA-256, defanged, at most 50).

Subjects, bodies, email addresses, message IDs, notes and file names are not sent. A URL or domain can still identify a person (for example in a query string), so review the preview first.

## Example searches

A case is sent again when it changes, so take the latest event per case.

```
index=phishing sourcetype="phishtrace:case" event_type=phishtrace_case
| dedup case_id sortby -_time
| timechart span=1d count

... | dedup case_id sortby -_time | stats count by verdict
... | dedup case_id sortby -_time | where risk_score>=65 | table case_id verdict risk_score priority status
... | dedup case_id sortby -_time | spath path=indicators{} output=ioc | mvexpand ioc
    | spath input=ioc | stats dc(case_id) as cases by type value | where cases>1
... | timechart span=1d count by status
... | dedup case_id sortby -_time | mvexpand techniques{} | stats count by techniques{}
```
