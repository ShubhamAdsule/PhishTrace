# User guide

## Add a message
**New investigation** accepts up to 10 `.eml` or `.msg` files (25 MB each) by drag and drop, pasted raw source, pasted headers only, or a synthetic sample. Each file reports its own result. A duplicate opens the existing case. Prefer `.eml`: `.msg` headers are reconstructed.

## Investigate
Start at **Overview**: verdict, score, confidence, coverage, findings and next steps. The side menu groups the rest: email, authentication, routing, content, URLs, attachments, indicators, intelligence, graph, related cases, ATT&CK, playbooks, timeline, reports.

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
