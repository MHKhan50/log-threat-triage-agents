# Research paper progress — Configuration Baseline Auditing

## Proposed subsection
The defensive auditor performs a local, read-only comparison between an approved key=value baseline and a current configuration snapshot. It distinguishes added, removed, and changed settings and redacts values for secret-like keys.

## Evaluation
- Test deterministic diff correctness on synthetic fixtures.
- Verify secret-like values are not exposed in generated findings.
- Compare results with manual review.
- Document that configuration drift is a review signal, not proof of compromise or a vulnerability.
