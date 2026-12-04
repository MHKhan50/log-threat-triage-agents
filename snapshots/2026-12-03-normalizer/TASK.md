# Day 3 — Log Normalization and Incident Timeline

## Objective
Convert simple key=value log lines into a consistent schema and sort them into a readable event timeline.

## Acceptance criteria
- Parse timestamp, source, event, user, status, and asset fields.
- Preserve malformed lines as parse errors rather than silently dropping them.
- Sort valid events chronologically.
- Show a count by status for quick defensive triage.
- Export normalized events as JSON.
