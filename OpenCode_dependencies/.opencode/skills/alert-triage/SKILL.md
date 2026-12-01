---
name: alert-triage
description: Classify and prioritize security alerts, assign initial severity, and manage the alert queue.
---

## What I do

- Classify alerts by type and severity.
- Prioritize the queue so the highest-risk items surface first.
- Distinguish true positives from noise and false positives.

## When to use me

Use this when the operator asks to triage alerts, summarize what fired, or
prioritize an alert queue.

## Method

1. Enumerate alerts in the time window (count by severity, source, host).
2. Characterize the top candidates before drilling in.
3. Assign a provisional severity and a rationale grounded in the alert data.
4. Flag anything that needs escalation rather than resolving it yourself.

## Output

A prioritized list with severity, host, signature, and one-line rationale per
item. Cite the tool result behind each classification.
