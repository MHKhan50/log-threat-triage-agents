"""Read-only key=value configuration comparison for authorized snapshots."""
SECRET_HINTS = ("password", "passwd", "secret", "token", "private_key", "api_key")

def parse_config(text):
    values = {}
    for line_number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(f"Line {line_number}: expected key=value.")
        key, value = line.split("=", 1)
        key = key.strip()
        if not key:
            raise ValueError(f"Line {line_number}: key cannot be empty.")
        values[key] = value.strip()
    return values

def _safe_value(key, value):
    lowered = key.lower()
    if any(hint in lowered for hint in SECRET_HINTS):
        return "[REDACTED]"
    return value

def compare_configs(baseline_text, current_text):
    baseline = parse_config(baseline_text)
    current = parse_config(current_text)
    baseline_keys, current_keys = set(baseline), set(current)
    added = sorted(current_keys - baseline_keys)
    removed = sorted(baseline_keys - current_keys)
    changed = sorted(key for key in baseline_keys & current_keys
                     if baseline[key] != current[key])
    return {
        "added": [{"key": key, "current": _safe_value(key, current[key])} for key in added],
        "removed": [{"key": key, "baseline": _safe_value(key, baseline[key])} for key in removed],
        "changed": [{
            "key": key,
            "baseline": _safe_value(key, baseline[key]),
            "current": _safe_value(key, current[key]),
        } for key in changed],
        "review_note": "Differences are not automatically vulnerabilities; review against approved policy.",
    }
