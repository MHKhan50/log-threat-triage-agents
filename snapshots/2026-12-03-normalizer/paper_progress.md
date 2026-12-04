# Research paper progress — Day 3

## Proposed subsection: Defensive event normalization
The prototype maps simple synthetic or authorized key=value records into a common event schema and sorts valid records by ISO-8601 timestamp. Malformed lines are retained as explicit parse errors to support auditability.

## Evaluation plan
- Test timestamp parsing across UTC offsets and malformed values.
- Measure parse success on a documented synthetic dataset.
- Compare manual timeline construction with normalized output.
- Treat status counts as descriptive summaries, not incident severity or proof of compromise.
