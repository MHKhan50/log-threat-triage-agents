# Task 3 — Dependency Inventory & SBOM-lite

## Acceptance criteria
- Parse package declarations from a requirements.txt-like input.
- Ignore comments, blank lines, and editable/local options with explicit notes.
- Normalize package names per common Python naming conventions.
- Identify exact duplicate normalized names.
- Mark packages without an explicit version constraint as unpinned.
- Generate deterministic JSON inventory with source line numbers.
- Do not install, download, scan, or make unsupported vulnerability claims.
