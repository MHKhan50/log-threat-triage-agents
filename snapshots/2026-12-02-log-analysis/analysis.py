import re
def parse_logs(text):
    rows=[]
    for line in text.splitlines():
        fields=dict(re.findall(r"([A-Za-z_]+)=([^\\s]+)",line.strip()))
        if fields: rows.append({"raw_line":line.strip(),"fields":fields})
    return rows
def baseline_flags(events):
    flags=[]
    for event in events:
        f=event["fields"]
        try: count=int(f.get("count","0")) if f.get("event")=="failed_login" else 0
        except ValueError: count=0
        if count>=5:
            flags.append({"event":event["raw_line"],"flag":"repeated_failed_login",
              "reason":"Synthetic rule: failed_login count >= 5","confidence":"low"})
        if f.get("event")=="backup_job" and f.get("status")=="failed":
            flags.append({"event":event["raw_line"],"flag":"backup_job_failed",
              "reason":"Supplied log states backup job failed","confidence":"low"})
    return flags
