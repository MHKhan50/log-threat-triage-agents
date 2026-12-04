# CyberShield WarAI — Daily Task (2026-12-03)
## New module: Critical-Infrastructure Resilience Exercise Planner

Create safe, defensive tabletop exercises for continuity and recovery planning.
Given a service profile and a synthetic disruption scenario, the tool produces
a structured exercise brief: affected service, business impact prompts, recovery
objectives to discuss, decision injects, and an after-action checklist.

This is a planning aid only. It does not scan systems, generate attack traffic,
or provide exploitation instructions.

### Run
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python planner.py --input data/scenario.json --out reports/exercise.json
pytest -q
```

### Deliverables
- `cyber_resilience/planner.py`: scenario validation and exercise generation
- `planner.py`: CLI
- `data/scenario.json`: fictional water-utility exercise
- `tests/`: validation and output tests
- `TASK_TRACKER.md`: today's module and exclusions
