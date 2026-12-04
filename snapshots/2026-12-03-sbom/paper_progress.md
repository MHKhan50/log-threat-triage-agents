# Research paper progress — Software Supply-Chain Inventory

## Research contribution
A deterministic local manifest parser creates an SBOM-lite inventory for Python dependencies, normalizes package names, and surfaces duplicate or unconstrained declarations. The module is deliberately separated from vulnerability scanning and package installation.

## Evaluation plan
Measure parsing coverage on synthetic requirements files, compare generated inventories with manually curated ground truth, test normalization edge cases, and report skipped directives. Do not infer vulnerability or safety status from inventory metadata.
