"""Parser for synthetic/authorized key=value security log lines."""
from datetime import datetime

ALLOWED_KEYS = {"timestamp", "source", "event", "user", "status", "asset"}

def parse_line(line):
    fields = {}
    for token in line.strip().split():
        if "=" not in token:
            continue
        key, value = token.split("=", 1)
        if key in ALLOWED_KEYS:
            fields[key] = value.strip().strip('"')
    required = ("timestamp", "source", "event")
    missing = [key for key in required if not fields.get(key)]
    if missing:
        return {"parse_error": f"Missing required fields: {', '.join(missing)}",
                "raw": line.rstrip()}
    try:
        parsed_time = datetime.fromisoformat(fields["timestamp"].replace("Z", "+00:00"))
    except ValueError:
        return {"parse_error": "Invalid ISO-8601 timestamp", "raw": line.rstrip()}
    return {
        "timestamp": parsed_time.isoformat(),
        "source": fields["source"],
        "event": fields["event"],
        "user": fields.get("user", "unknown"),
        "status": fields.get("status", "unspecified"),
        "asset": fields.get("asset", "unspecified"),
    }

def build_timeline(text):
    events, errors = [], []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        item = parse_line(line)
        if "parse_error" in item:
            errors.append({"line": line_number, **item})
        else:
            events.append(item)
    events.sort(key=lambda item: item["timestamp"])
    return {"events": events, "errors": errors}
