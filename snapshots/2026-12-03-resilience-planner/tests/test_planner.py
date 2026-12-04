import pytest
from cyber_resilience.planner import build_exercise

def sample():
    return {"exercise_name":"Test","sector":"water","critical_service":"distribution",
            "disruption":"Synthetic outage","maximum_tolerable_downtime_hours":4,
            "key_dependencies":["manual procedure"]}

def test_builds_safe_tabletop_brief():
    result = build_exercise(sample())
    assert result["classification"].startswith("SYNTHETIC TABLETOP")
    assert len(result["decision_injects"]) == 3
    assert "live infrastructure" in result["safety_note"]

def test_missing_field_rejected():
    s = sample()
    del s["sector"]
    with pytest.raises(ValueError):
        build_exercise(s)

def test_invalid_downtime_rejected():
    s = sample()
    s["maximum_tolerable_downtime_hours"] = 0
    with pytest.raises(ValueError):
        build_exercise(s)
