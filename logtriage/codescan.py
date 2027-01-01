"""Logs and code together: attacks seen in the logs matched with weaknesses MÜHENDİS found in the code.

    muhendis scan --root ~/Developer/site --json > scan.json
    python -m logtriage scan access.log --code-scan scan.json

An SQL injection attempt in the logs means more when the code builds SQL from strings; a command-injection attempt
means more when the code runs shell commands from text. Each match names the log finding and the code line, so the
fix can start from the line that is both attacked and weak. A match is a reason to look first, not proof that the
attack worked.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

MATCH = {
    "sql_injection": {"S-sql"},
    "command_injection": {"S-shell", "S-eval"},
    "path_traversal": {"S-tmp"},
    "sensitive": {"S-secret", "S-key", "S-debug"},
}
WHY = {
    "sql_injection": "SQL built from strings in the code, and SQL injection attempts in the logs",
    "command_injection": "shell commands or eval on data in the code, and command injection attempts in the logs",
    "path_traversal": "temporary or user-given file paths in the code, and path traversal attempts in the logs",
    "sensitive": "secrets or debug mode in the code, and requests for secret files in the logs",
}


def load(path: Path) -> List[Dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data if isinstance(data, list) else data.get("findings", [])


def link(log_findings, code: List[Dict]) -> List[Dict]:
    """Pairs of (attack seen in the logs, weakness in the code) that make each other more serious."""
    out = []
    for f in log_findings:
        text = (f.why + " " + " ".join(f.parts)).lower()
        seen = [k for k in ("sql_injection", "command_injection", "path_traversal") if k in text]
        if "sensitive path" in text:
            seen.append("sensitive")
        for kind in seen:
            for c in code:
                if c.get("rule") in MATCH[kind]:
                    out.append({"attack": kind, "source": f.entity, "log_severity": f.severity,
                                "code": f"{c.get('file')}:{c.get('line')}", "rule": c.get("rule"),
                                "code_severity": c.get("severity"), "why": WHY[kind], "evidence": f.lines[:1]})
    return out


def markdown(pairs: List[Dict], code: List[Dict]) -> str:
    lines = ["", "## Logs and code together (MÜHENDİS scan)", ""]
    if pairs:
        lines.append("Look at these first: the attack in the logs meets a matching weakness in the code.")
        lines.append("")
        for p in pairs:
            lines.append(f"- **{p['code']}** ({p['rule']}, {p['code_severity']}) and {p['source']} "
                         f"({p['log_severity']}): {p['why']}" + (f"\n  - log: `{p['evidence'][0]}`" if p["evidence"]
                                                                   else ""))
    else:
        lines.append("No attack in these logs matches a weakness found in the code.")
    high = [c for c in code if c.get("severity") == "high"]
    if high:
        lines += ["", f"High-severity code findings ({len(high)}):", ""]
        lines += [f"- {c.get('file')}:{c.get('line')} [{c.get('rule')}] {c.get('message')}" for c in high[:20]]
    lines += ["", "A match is a reason to look first, not proof that an attack worked."]
    return "\n".join(lines) + "\n"
