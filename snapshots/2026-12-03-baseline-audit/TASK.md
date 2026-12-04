# Task 2 — Configuration Baseline Auditor

## Goal
Provide deterministic, read-only comparison of two configuration snapshots.

## Acceptance criteria
- Parse simple key=value lines.
- Ignore blank lines and comments.
- Report added, removed, and changed keys separately.
- Never print values for keys that appear secret-like; report only that they differ.
- Preserve clear review notes and export JSON.
- No remote access, scanning, remediation, or offensive functionality.
