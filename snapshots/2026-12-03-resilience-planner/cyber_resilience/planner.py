REQUIRED = {"exercise_name", "sector", "critical_service", "disruption",
            "maximum_tolerable_downtime_hours", "key_dependencies"}

def build_exercise(s):
    missing = REQUIRED - set(s)
    if missing:
        raise ValueError(f"Missing required fields: {', '.join(sorted(missing))}")
    downtime = s["maximum_tolerable_downtime_hours"]
    if not isinstance(downtime, (int, float)) or downtime <= 0:
        raise ValueError("maximum_tolerable_downtime_hours must be a positive number")
    deps = s["key_dependencies"]
    if not isinstance(deps, list) or not deps or not all(isinstance(x, str) and x.strip() for x in deps):
        raise ValueError("key_dependencies must be a non-empty list of names")
    return {
      "exercise_name": s["exercise_name"],
      "classification": "SYNTHETIC TABLETOP — NOT AN OPERATIONAL ALERT",
      "sector": s["sector"],
      "critical_service": s["critical_service"],
      "scenario_summary": s["disruption"],
      "planning_parameters": {
        "maximum_tolerable_downtime_hours": downtime,
        "key_dependencies": deps
      },
      "discussion_objectives": [
        "Identify who has authority to declare a continuity incident",
        "Describe safe manual or degraded-service procedures",
        "Determine how service status is communicated to staff and the public",
        "Identify dependencies and suppliers that require confirmation",
        "Agree how recovery integrity and service quality will be validated"
      ],
      "decision_injects": [
        {"phase":"initial","prompt":"Primary service is unavailable. What facts must be confirmed before communicating impact?"},
        {"phase":"continuity","prompt":"A key dependency remains unavailable. Which approved fallback process is available, and who authorizes it?"},
        {"phase":"recovery","prompt":"Service is restored but data freshness is uncertain. What checks are required before normal operations resume?"}
      ],
      "after_action_checklist": [
        "Record decisions, owners and timestamps",
        "Document gaps in contact and escalation procedures",
        "Compare recovery performance with the stated downtime objective",
        "Assign corrective actions with owners and due dates",
        "Schedule a follow-up exercise"
      ],
      "safety_note": "Use fictional scenarios and approved internal continuity plans. Do not test against live infrastructure."
    }
