# CyberShield WarAI
**Multi-Agent AI Framework for Cyber Threat Intelligence & Critical Infrastructure Resilience**

A defensive-only research prototype. It analyses public cyber advisories and *synthetic, non-routable lab logs* to help explain defensive risks to critical services. It does not scan networks, exploit systems, generate malware, or execute response actions.

## Features
- Five stages: threat intelligence, synthetic-log review, defensive classification, evidence/false-positive review, and incident reporting.
- Local Ollama inference.
- Transparent text output and Markdown export.
- Synthetic log sample included.

## Requirements
macOS, Python 3.10+, Ollama, and one local model such as `qwen2.5:7b`.

## Run
```bash
ollama serve
ollama pull qwen2.5:7b   # skip if already installed
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

## Safety
- Use only synthetic logs or systems you are explicitly authorised to assess.
- No active scanning, exploitation, credential testing, persistence, evasion, malware, or offensive instructions.
- Do not submit secrets, personal data, real IP addresses, or sensitive infrastructure topology.
- Treat all findings as triage hypotheses; validate with approved security tooling and a human analyst.

## Suggested GitHub repository
`cybershield-warai`
