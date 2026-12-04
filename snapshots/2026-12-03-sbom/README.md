# CyberShield WarAI — Task 3: Software Dependency Inventory & SBOM-lite

A defensive software-supply-chain module that reads a local Python requirements file and creates a transparent dependency inventory. It identifies unpinned declarations, duplicate package declarations, and direct dependencies.

It does not fetch packages, install software, query vulnerability databases, or claim that a package is vulnerable.

## Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
streamlit run app.py
```

## Deliverables
- Parse requirements-style declarations
- Normalize package names
- Create an SBOM-lite JSON inventory
- Flag unpinned and duplicate declarations
- Export report for defensive review

Use only project manifests you are authorized to inspect. Do not paste secrets or private repository credentials.
