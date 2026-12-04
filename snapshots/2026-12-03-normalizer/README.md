# CyberShield WarAI — Day 3 Task Pack (2026-12-03)

A defensive-only research prototype for normalizing **synthetic or explicitly authorized** security logs.
Today's increment creates a normalized event timeline from simple key=value records.

## Run
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m unittest discover -s tests -v
python app.py
```
Open the local URL printed by Streamlit.

## Safety
Use synthetic or authorized logs only. This tool performs defensive triage and timeline organization.
It does not exploit systems, scan targets, provide persistence, or automate response actions.
