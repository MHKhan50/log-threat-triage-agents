import requests
from datetime import datetime, timezone

AGENTS = [
    ("1. Threat Intelligence Agent",
     "Summarise the supplied public advisory: affected product/version if stated, defensive impact, and vendor-recommended mitigations. Do not add exploit steps."),
    ("2. Synthetic Log Analysis Agent",
     "Review only the supplied synthetic lab logs. Identify notable sequences and anomalies. Do not infer a real compromise from a single event."),
    ("3. Defensive Classification Agent",
     "Classify each concern as informational/low/medium/high/unknown based only on evidence. Explain confidence and avoid unsupported attribution."),
    ("4. Security Verification Agent",
     "Check internal consistency, identify benign explanations and false-positive possibilities, and list evidence needed for validation."),
    ("5. Incident Report Agent",
     "Write a defensive incident report: summary, observed indicators, confidence, potential service impact, containment considerations at a high level, recovery priorities, and evidence gaps.")
]

SYSTEM = """You are a defensive cybersecurity research assistant. Analyse only user-provided public advisories and synthetic or explicitly authorised logs.
Do not provide exploit instructions, malware, persistence, evasion, credential theft, active scanning, or offensive actions.
Do not invent indicators, IPs, vulnerabilities, attribution, or facts. Separate observations from hypotheses.
Recommend human validation and established vendor guidance. Never execute actions."""

def ask_ollama(prompt, base_url, model):
    response = requests.post(
        base_url.rstrip("/") + "/api/chat",
        json={"model": model, "stream": False, "messages": [
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": prompt}
        ], "options": {"temperature": 0.2}},
        timeout=240
    )
    response.raise_for_status()
    return response.json()["message"]["content"]

def run_pipeline(source_text, base_url, model):
    outputs = []
    for title, instruction in AGENTS:
        prompt = f"""Task: {instruction}

Supplied material:
{source_text}

Prior analysis:
{chr(10).join(outputs) if outputs else "None"}

Return concise structured findings. Mark unknowns explicitly."""
        outputs.append(f"## {title}\n\n{ask_ollama(prompt, base_url, model)}")
    header = (
        "# CyberShield WarAI — Preliminary Defensive Incident Report\n\n"
        f"Generated: {datetime.now(timezone.utc).isoformat()}\n\n"
        "> **Research prototype.** Findings are model-generated triage hypotheses, not confirmed incidents. "
        "Validate with an authorised human analyst before taking action.\n\n"
    )
    return header + "\n\n".join(outputs)
