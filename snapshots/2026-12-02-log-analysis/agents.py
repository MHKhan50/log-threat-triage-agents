import json,requests
from datetime import datetime,timezone
from analysis import parse_logs,baseline_flags
SYSTEM="""Defensive cybersecurity research assistant. Analyse public advisories and synthetic or
explicitly authorised defensive logs only. No exploit instructions, malware, persistence, evasion,
credential theft or active scanning. Never invent indicators or attribution. Human validation required."""
def ask(prompt,url,model):
 r=requests.post(url.rstrip("/")+"/api/chat",json={"model":model,"stream":False,"format":"json",
  "messages":[{"role":"system","content":SYSTEM},{"role":"user","content":prompt}],
  "options":{"temperature":0.1}},timeout=240);r.raise_for_status()
 raw=r.json()["message"]["content"]
 try:return json.loads(raw)
 except json.JSONDecodeError:return {"raw_output":raw,"parse_warning":"Invalid JSON"}
def run_pipeline(source,url,model):
 events=parse_logs(source); flags=baseline_flags(events)
 results={"parsed_synthetic_events":events,"heuristic_review_flags":flags}
 tasks={"advisory_summary":"Summarise supplied public advisory facts only and list unknowns. JSON.",
 "event_review":"Review observations and possible benign explanations. JSON.",
 "defensive_classification":"Classify evidence-supported concerns informational/low/medium/high/unknown with confidence. JSON.",
 "false_positive_review":"Identify benign explanations, evidence gaps and validation questions. JSON.",
 "incident_report":"Draft defensive report with summary, observations, confidence and evidence gaps. JSON."}
 for name,task in tasks.items():
  results[name]=ask(f"Task: {task}\nInput:\n{source}\nParsed events:\n{json.dumps(events)}\nFlags:\n{json.dumps(flags)}\nPrior:\n{json.dumps(results)}",url,model)
 return {"project":"CyberShield WarAI","generated_at_utc":datetime.now(timezone.utc).isoformat(),
 "status":"preliminary_defensive_triage","agents":results,
 "notice":"Heuristic flags are not a security verdict. Authorised analyst validation required."}
