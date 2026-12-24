# User guide

## Analyze an email
PhishTrace opens on **Analyze email**. Upload up to 10 `.eml` or `.msg` files (25 MB each). Raw source, headers only and synthetic samples are under the expandable sections below the upload box. One file opens its result at once; several are listed, each with its own result. A duplicate opens the existing case. Prefer `.eml`: `.msg` headers are reconstructed.

## Read the result
- **Verdict and risk score.** Points from matched rules out of 100, with the thresholds marked (suspicious from 35, likely phishing from 65). The score is not a probability, and a quiet or inconclusive result does not mean the email is safe.
- **Where the points came from** and **What was checked**: points by category, and which areas could be assessed.
- **Recommendations** and **findings** with their evidence.
- **Threat intelligence**: choose indicators to look up. Nothing is sent until you confirm.
- **Limits of this result**: what the analysis could not establish.

## Investigate further
**Advanced investigation** opens the workspace; **Back to results** returns. Its side menu groups email, authentication, routing, content, URLs, attachments, indicators, intelligence, graph, related cases, ATT&CK, playbooks, timeline, reports and case management. **Triage and notes** and **Report and export** open those sections directly.

Related cases share an indicator. That alone does not prove a common attacker.

## Manage the case
Under **Case management** set status, priority, category, assignee and tags; add notes (they cannot be edited); override the verdict with a justification; re-assess; or delete.

Statuses: New, In progress, Pending review, Escalated, Resolved, Closed, Reopened. Only sensible transitions are offered.

## Delete and retention
Export first if you need a record. Deletion asks for a reason and permanently removes the case and its evidence file; the audit log keeps the case number, hash and reason. Retention only **flags** old resolved or closed cases; nothing is deleted automatically.

## Export
PDF, JSON and CSV. Indicators are defanged unless you choose exact values. Exports can contain personal data.

## Header tools
Global search, compact or comfortable density, light or dark theme.
