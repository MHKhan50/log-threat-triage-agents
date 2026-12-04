# CyberShield WarAI — New Task 2 (2026-12-03)
## Defensive Configuration Baseline Auditor

This increment compares a supplied approved baseline with a current synthetic/authorized configuration snapshot.
It reports differences for defensive review. It does not change configurations, connect to hosts, scan networks, or exploit systems.

### Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
streamlit run app.py
```

### Today's deliverable
- Compare baseline and current key=value configuration snapshots.
- Identify added, removed, and changed settings.
- Summarize differences in a review-friendly report.
- Export findings as JSON.

Use only configurations you own or are authorized to assess. Do not paste secrets, tokens, passwords, or private keys.
