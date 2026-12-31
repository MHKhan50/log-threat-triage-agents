"""More log sources and detections, all read-only and on this computer.

Reads JSON lines, syslog, CSV, Windows Security event exports and firewall (ufw/iptables) logs into one event shape,
learns log templates (Drain-style masking), and finds password spraying, odd-hour or new-place logins, new admins,
rare templates and spikes. Findings carry MITRE ATT&CK technique names, can be matched with Sigma rules, are joined
into incidents, filtered by past analyst decisions, scored by asset importance, and reported in English or Roman
Urdu. Nothing here blocks an account or changes a firewall; those steps stay with a person.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Iterable, List, Optional

BLUE, YELLOW, GREEN, RED = "#1F5AA6", "#F2B705", "#5BAE5B", "#D62828"
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d+\s[\d:]{8})\s(?P<host>\S+)\s(?P<prog>[\w./-]+)(?:\[\d+\])?:\s(?P<msg>.*)"
)
UFW = re.compile(
    r"\[UFW (?P<action>\w+)\].*?SRC=(?P<src>\S+) DST=(?P<dst>\S+).*?PROTO=(?P<proto>\w+)"
    r"(?:.*?DPT=(?P<dpt>\d+))?"
)
WIN = {
    "4624": "logon_success",
    "4625": "logon_failure",
    "4720": "account_created",
    "4728": "added_to_admin_group",
    "4732": "added_to_admin_group",
    "4756": "added_to_admin_group",
    "4672": "special_privileges",
    "1102": "audit_log_cleared",
    "4740": "account_locked",
}
ATTACK = {
    "ssh_brute_force": ("T1110.001", "Brute Force: Password Guessing"),
    "password_spraying": ("T1110.003", "Brute Force: Password Spraying"),
    "ssh_login_after_brute_force": ("T1078", "Valid Accounts"),
    "odd_login": ("T1078", "Valid Accounts"),
    "new_admin": ("T1098", "Account Manipulation"),
    "account_created": ("T1136", "Create Account"),
    "audit_log_cleared": ("T1070.001", "Indicator Removal: Clear Windows Event Logs"),
    "web_attack": ("T1190", "Exploit Public-Facing Application"),
    "port_scan": ("T1046", "Network Service Discovery"),
    "sudo_failure": ("T1548.003", "Abuse Elevation Control Mechanism: Sudo"),
    "rare_template": ("", "Unusual log pattern (no technique)"),
    "spike": ("", "Volume spike (no technique)"),
}
STEPS = {
    "password_spraying": [
        "Check whether any targeted account logged in afterwards",
        "Turn on MFA for those accounts",
        "Consider blocking the source (a person decides)",
    ],
    "odd_login": [
        "Ask the account owner whether it was them",
        "Check what the session did",
        "If not them: reset the password and end sessions (a person decides)",
    ],
    "new_admin": [
        "Confirm a change request exists for this admin",
        "If none: remove the rights (a person decides)",
        "Review what the account did since",
    ],
    "account_created": ["Confirm who created the account and why"],
    "audit_log_cleared": ["Treat as serious: find who cleared it", "Keep a copy of remaining logs"],
    "port_scan": ["Check that only needed ports are open", "Watch for follow-up connections from the source"],
    "ssh_brute_force": ["Use SSH keys instead of passwords", "Consider fail2ban (a person decides)"],
    "ssh_login_after_brute_force": ["Check who used the account", "Change the password and remove unknown keys"],
    "web_attack": ["Check whether any attack request succeeded", "Patch the application"],
    "rare_template": ["Read the lines and decide whether they matter"],
    "spike": ["Find what caused the jump in volume"],
}
URDU_KIND = {
    "password_spraying": "Bohat se accounts par kuch password aazmana",
    "odd_login": "Ajeeb waqt ya nayi jagah se login",
    "new_admin": "Naya admin ya ijazat mein izafa",
    "account_created": "Naya account bana",
    "audit_log_cleared": "Audit log mitaya gaya",
    "port_scan": "Ports ki talaash (scan)",
    "ssh_brute_force": "SSH password guess karna",
    "web_attack": "Website pe hamla",
    "rare_template": "Ghair maamooli log",
    "spike": "Logs mein achanak izafa",
    "ssh_login_after_brute_force": "Password guessing ke baad login",
    "sudo_failure": "Sudo ki nakaam koshish",
}


@dataclass
class Event:
    ts: Optional[datetime]
    host: str = ""
    source: str = ""
    kind: str = ""
    user: str = ""
    ip: str = ""
    msg: str = ""
    extra: Dict = field(default_factory=dict)


@dataclass
class Alert:
    kind: str
    entity: str
    score: int
    why: str
    ts: Optional[datetime] = None
    host: str = ""
    evidence: List[str] = field(default_factory=list)

    @property
    def technique(self) -> str:
        t, name = ATTACK.get(self.kind, ("", ""))
        return f"{t} {name}".strip()

    @property
    def severity(self) -> str:
        return "HIGH" if self.score >= 70 else "MEDIUM" if self.score >= 40 else "LOW"


def _ts(s: str, year: int = 2026) -> Optional[datetime]:
    s = (s or "").strip()
    for f in (
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%d/%m/%Y %H:%M:%S",
        "%m/%d/%Y %I:%M:%S %p",
    ):
        try:
            return datetime.strptime(s.replace("Z", "")[:26], f)
        except ValueError:
            pass
    try:
        return datetime.strptime(f"{year} {' '.join(s.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def detect_format(text: str) -> str:
    """json, syslog, firewall, windows, csv or unknown, from the first lines."""
    first = [ln for ln in text.splitlines()[:10] if ln.strip()]
    if not first:
        return "unknown"
    if all(ln.lstrip().startswith("{") for ln in first) or text.lstrip().startswith("["):
        return "json"
    if any(UFW.search(ln) for ln in first):
        return "firewall"
    if any(SYSLOG.match(ln) for ln in first):
        return "syslog"
    if "," in first[0]:
        head = first[0].lower()
        return "windows" if ("eventid" in head.replace(" ", "") or "event id" in head) else "csv"
    return "unknown"


def _win_row(r: Dict) -> Event:
    k = {re.sub(r"[^a-z]", "", a.lower()): v for a, v in r.items()}
    eid = str(k.get("eventid", "")).strip()
    msg = k.get("message", "") or k.get("taskcategory", "")
    user = k.get("targetusername") or k.get("accountname") or k.get("user") or ""
    if not user:
        m = re.search(r"Account Name:\s+(\S+)", msg)
        user = m.group(1) if m else ""
    ip = k.get("ipaddress") or k.get("sourcenetworkaddress") or (IP.search(msg).group(0) if IP.search(msg) else "")
    return Event(
        _ts(k.get("timecreated") or k.get("dateandtime") or k.get("date") or ""),
        k.get("computer", ""),
        "windows",
        WIN.get(eid, f"event_{eid}"),
        user,
        ip,
        msg[:300],
        {"event_id": eid, "group": k.get("groupname", "")},
    )


def _syslog_line(ln: str) -> Event:
    m = SYSLOG.match(ln)
    msg = m["msg"] if m else ln
    kind, user = "message", ""
    if re.search(r"Failed password|authentication failure", msg):
        kind = "logon_failure"
    elif re.search(r"Accepted (password|publickey)", msg):
        kind = "logon_success"
    elif re.search(r"useradd|new user:", msg):
        kind = "account_created"
    elif re.search(r"usermod .*-a?G\s*(sudo|wheel|admin)|add '\S+' to group '(sudo|wheel|admin)'", msg):
        kind = "added_to_admin_group"
    u = re.search(r"(?:for (?:invalid user )?|user[= ]'?|name=)([\w.-]+)", msg)
    user = u.group(1) if u else ""
    ip = IP.search(msg)
    return Event(
        _ts(m["ts"]) if m else None, m["host"] if m else "", "syslog", kind, user, ip.group(0) if ip else "", msg[:300]
    )


def _fw_line(ln: str) -> Optional[Event]:
    m = UFW.search(ln)
    if not m:
        return None
    s = SYSLOG.match(ln)
    return Event(
        _ts(s["ts"]) if s else None,
        s["host"] if s else "",
        "firewall",
        "fw_" + m["action"].lower(),
        "",
        m["src"],
        ln[-200:],
        {"dst": m["dst"], "port": m["dpt"] or "", "proto": m["proto"]},
    )


def read_events(path: Path) -> List[Event]:
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    fmt = detect_format(text)
    out: List[Event] = []
    if fmt == "json":
        rows = (
            json.loads(text)
            if text.lstrip().startswith("[")
            else [json.loads(x) for x in text.splitlines() if x.strip()]
        )
        for r in rows:
            flat = {k.lower(): v for k, v in r.items()}
            if "eventid" in flat or "event_id" in flat:
                out.append(_win_row({"EventID": flat.get("eventid", flat.get("event_id")), **r}))
                continue
            msg = str(flat.get("message") or flat.get("msg") or "")
            e = _syslog_line(msg)
            out.append(
                Event(
                    _ts(str(flat.get("timestamp") or flat.get("@timestamp") or flat.get("time") or "")),
                    str(flat.get("host") or flat.get("hostname") or ""),
                    "json",
                    str(flat.get("event") or e.kind),
                    str(flat.get("user") or e.user),
                    str(flat.get("ip") or flat.get("src_ip") or e.ip),
                    msg[:300],
                )
            )
    elif fmt in ("windows", "csv"):
        for r in csv.DictReader(io.StringIO(text)):
            if fmt == "windows":
                out.append(_win_row(r))
            else:
                low = {k.lower(): v for k, v in r.items()}
                msg = low.get("message", "") or " ".join(str(v) for v in r.values())
                e = _syslog_line(msg)
                out.append(
                    Event(
                        _ts(low.get("timestamp", "") or low.get("time", "")),
                        low.get("host", ""),
                        "csv",
                        low.get("event", e.kind),
                        low.get("user", e.user),
                        low.get("ip", e.ip),
                        msg[:300],
                    )
                )
    elif fmt == "firewall":
        out = [e for e in (_fw_line(ln) for ln in text.splitlines()) if e]
    elif fmt == "syslog":
        out = [_syslog_line(ln) for ln in text.splitlines() if ln.strip()]
    else:
        raise ValueError(f"{path}: format not recognised")
    return out


def template(msg: str) -> str:
    """Drain-style template: numbers, IPs, hex ids, paths and quoted values become <*>."""
    t = IP.sub("<IP>", msg)
    t = re.sub(r"\b0x[0-9a-f]+\b|\b[0-9a-f]{8,}\b", "<HEX>", t, flags=re.I)
    t = re.sub(r"(?:/[\w.-]+)+", "<PATH>", t)
    t = re.sub(r"'[^']*'|\"[^\"]*\"", "<STR>", t)
    t = re.sub(r"\b\d+\b", "<NUM>", t)
    t = re.sub(r"(for (?:invalid user )?|user[= ])[\w.-]+", r"\1<USER>", t)
    return " ".join(t.split())


def templates(events: Iterable[Event]) -> Counter:
    return Counter(template(e.msg) for e in events if e.msg)


def spraying(events: List[Event], min_users: int = 5, max_tries: int = 3) -> List[Alert]:
    """Many accounts, few tries each, from one source: password spraying (not one-account guessing)."""
    per = defaultdict(lambda: defaultdict(int))
    first = {}
    for e in events:
        if e.kind == "logon_failure" and e.ip:
            per[e.ip][e.user] += 1
            first.setdefault(e.ip, e.ts)
    out = []
    for ip, users in per.items():
        if len(users) >= min_users and max(users.values()) <= max_tries:
            out.append(
                Alert(
                    "password_spraying",
                    ip,
                    min(100, 40 + 5 * len(users)),
                    f"{len(users)} accounts tried, at most {max(users.values())} times each",
                    first[ip],
                    evidence=sorted(users)[:10],
                )
            )
    return out


def odd_logins(events: List[Event], work=(7, 20), baseline_days: int = 14) -> List[Alert]:
    """Successful logins at night/weekend, or from an IP the account had not used before."""
    seen = defaultdict(set)
    out = []
    ev = sorted((e for e in events if e.kind == "logon_success" and e.ts), key=lambda e: e.ts)
    start = ev[0].ts if ev else None
    for e in ev:
        reasons = []
        if not work[0] <= e.ts.hour < work[1]:
            reasons.append(f"at {e.ts:%H:%M}")
        if e.ts.weekday() >= 5:
            reasons.append("at the weekend")
        learning = start and e.ts - start < timedelta(days=baseline_days) and not seen[e.user]
        if e.ip and seen[e.user] and e.ip not in seen[e.user]:
            reasons.append(f"from a new address {e.ip}")
        if e.ip:
            seen[e.user].add(e.ip)
        if reasons and not (learning and reasons == [f"from a new address {e.ip}"]):
            out.append(
                Alert(
                    "odd_login",
                    e.user or e.ip,
                    35 + 15 * len(reasons),
                    "login " + ", ".join(reasons),
                    e.ts,
                    e.host,
                    [e.msg],
                )
            )
    return out


def admin_changes(events: List[Event]) -> List[Alert]:
    out = []
    for e in events:
        if e.kind == "added_to_admin_group":
            out.append(
                Alert(
                    "new_admin",
                    e.user or "?",
                    75,
                    f"added to an admin group {e.extra.get('group', '')}".strip(),
                    e.ts,
                    e.host,
                    [e.msg],
                )
            )
        elif e.kind == "account_created":
            out.append(Alert("account_created", e.user or "?", 45, "new account created", e.ts, e.host, [e.msg]))
        elif e.kind == "audit_log_cleared":
            out.append(Alert("audit_log_cleared", e.user or e.host, 90, "security log cleared", e.ts, e.host, [e.msg]))
    return out


def port_scans(events: List[Event], min_ports: int = 15) -> List[Alert]:
    ports = defaultdict(set)
    first = {}
    for e in events:
        if e.source == "firewall" and e.extra.get("port"):
            ports[e.ip].add(e.extra["port"])
            first.setdefault(e.ip, e.ts)
    return [
        Alert("port_scan", ip, min(100, 30 + 2 * len(p)), f"{len(p)} different ports tried", first[ip])
        for ip, p in ports.items()
        if len(p) >= min_ports
    ]


def anomalies(events: List[Event], rare_max: int = 1, z: float = 3.0) -> List[Alert]:
    """No labels needed: templates seen only once, and hours whose volume is far above the usual."""
    tc = templates(events)
    out = []
    if len(tc) >= 5:
        for t, n in tc.items():
            if n <= rare_max:
                e = next(e for e in events if template(e.msg) == t)
                out.append(
                    Alert(
                        "rare_template",
                        e.host or "log",
                        30,
                        f"pattern seen {n} time(s): {t[:90]}",
                        e.ts,
                        e.host,
                        [e.msg],
                    )
                )
    hours = Counter(e.ts.replace(minute=0, second=0, microsecond=0) for e in events if e.ts)
    if len(hours) >= 6:
        vals = list(hours.values())
        mean = sum(vals) / len(vals)
        sd = math.sqrt(sum((v - mean) ** 2 for v in vals) / len(vals)) or 1
        for h, v in hours.items():
            if (v - mean) / sd >= z:
                out.append(Alert("spike", f"{h:%Y-%m-%d %H}:00", 40, f"{v} events in the hour (usual {mean:.0f})", h))
    return out


def detect(events: List[Event]) -> List[Alert]:
    al = spraying(events) + odd_logins(events) + admin_changes(events) + port_scans(events) + anomalies(events)
    return sorted(al, key=lambda a: (-a.score, a.ts or datetime.min))


# ---- Sigma (the common subset: field, field|contains/startswith/endswith, lists, and/or/not of selections) ----
def load_sigma(text: str) -> Dict:
    import yaml

    return yaml.safe_load(text)


def _match_sel(sel, ev: Dict) -> bool:
    if isinstance(sel, list):
        return any(_match_sel(s, ev) for s in sel)
    for key, want in sel.items():
        fname, *mods = key.split("|")
        val = str(ev.get(fname, ev.get(fname.lower(), "")))
        wants = want if isinstance(want, list) else [want]

        def ok(w, mods=mods, val=val):
            w = str(w)
            if "contains" in mods:
                return w.lower() in val.lower()
            if "startswith" in mods:
                return val.lower().startswith(w.lower())
            if "endswith" in mods:
                return val.lower().endswith(w.lower())
            return val.lower() == w.lower()

        if not (all(ok(w) for w in wants) if "all" in mods else any(ok(w) for w in wants)):
            return False
    return True


def sigma_match(rule: Dict, events: List[Event]) -> List[Alert]:
    det = rule.get("detection", {})
    cond = str(det.get("condition", "selection"))
    out = []
    for e in events:
        ev = {
            "EventID": e.extra.get("event_id", ""),
            "User": e.user,
            "IpAddress": e.ip,
            "Message": e.msg,
            "Image": e.extra.get("image", ""),
            "CommandLine": e.extra.get("cmd", e.msg),
            "Host": e.host,
            "kind": e.kind,
            "msg": e.msg,
            "user": e.user,
            "ip": e.ip,
        }
        expr = cond
        for name in sorted((k for k in det if k != "condition"), key=len, reverse=True):
            expr = re.sub(rf"\b{re.escape(name)}\b", str(_match_sel(det[name], ev)), expr)
        expr = expr.replace(" and not ", " and not ").replace("1 of selection*", "True")
        if re.fullmatch(r"[\sTrueFalsandotr()]+", expr) and eval(expr, {"__builtins__": {}}):  # noqa: S307
            level = {"critical": 90, "high": 75, "medium": 50, "low": 30}.get(rule.get("level", "medium"), 50)
            out.append(
                Alert(
                    "sigma:" + rule.get("title", "rule"),
                    e.user or e.ip or e.host,
                    level,
                    rule.get("title", ""),
                    e.ts,
                    e.host,
                    [e.msg],
                )
            )
    return out


# ---- incidents, past decisions, severity ----
def incidents(alerts: List[Alert], window_minutes: int = 60) -> List[Dict]:
    """Alerts about the same entity (or same host) close in time become one incident."""
    groups: List[List[Alert]] = []
    for a in sorted(alerts, key=lambda a: a.ts or datetime.min):
        for g in groups:
            last = g[-1]
            near = not (a.ts and last.ts) or abs(a.ts - last.ts) <= timedelta(minutes=window_minutes)
            if near and (a.entity in {x.entity for x in g} or (a.host and a.host in {x.host for x in g})):
                g.append(a)
                break
        else:
            groups.append([a])
    out = []
    for i, g in enumerate(groups, 1):
        out.append(
            {
                "id": f"INC-{i:03d}",
                "entities": sorted({a.entity for a in g}),
                "start": g[0].ts,
                "end": g[-1].ts,
                "score": min(100, max(a.score for a in g) + 5 * (len(g) - 1)),
                "kinds": sorted({a.kind for a in g}),
                "techniques": sorted({a.technique for a in g if a.technique}),
                "alerts": g,
            }
        )
    return sorted(out, key=lambda x: -x["score"])


def apply_feedback(alerts: List[Alert], decisions: List[Dict]) -> List[Alert]:
    """Analyst decisions [{kind, entity, verdict: false_positive|true_positive}]: drop repeats of false alarms,
    raise repeats of confirmed ones."""
    fp = {(d["kind"], d["entity"]) for d in decisions if d.get("verdict") == "false_positive"}
    tp = {(d["kind"], d["entity"]) for d in decisions if d.get("verdict") == "true_positive"}
    out = []
    for a in alerts:
        if (a.kind, a.entity) in fp:
            continue
        if (a.kind, a.entity) in tp:
            a.score, a.why = min(100, a.score + 15), a.why + " (confirmed before)"
        out.append(a)
    return out


def impact(alerts: List[Alert], assets: Dict[str, int]) -> List[Alert]:
    """Asset importance 1-5 (e.g. {"db01": 5}) moves the score: the same alert matters more on the database."""
    for a in alerts:
        w = assets.get(a.host, assets.get(a.entity, 3))
        a.score = max(0, min(100, round(a.score * (0.6 + 0.2 * w))))
    return alerts


def checklist(kind: str) -> List[str]:
    base = kind.split(":")[0]
    return STEPS.get(base, ["Read the evidence and decide"]) + ["Blocking, locking or deleting is a person's decision"]


# ---- sharing, reports, dashboard ----
def pseudonymise(alerts: List[Alert], salt: str = "") -> List[Dict]:
    """IPs and usernames replaced by stable pseudonyms so findings can be shared outside the team."""

    def p(x, kind):
        return f"{kind}-{hashlib.sha256((salt + x).encode()).hexdigest()[:8]}"

    users = set()
    for a in alerts:
        if a.entity and not IP.fullmatch(a.entity):
            users.add(a.entity)
        for line in a.evidence:
            if re.fullmatch(r"[\w.-]+", line):
                users.add(line)
            users.update(
                m.group(2) for m in re.finditer(r"((?:for (?:invalid user )?|user[= ]|name=)'?)([\w.-]+)", line)
            )
            users.update(m.group(1) for m in re.finditer(r"add '([\w.-]+)' to group", line))
    users -= {"invalid", "?"}
    rx = re.compile(r"\b(" + "|".join(sorted(map(re.escape, users), key=len, reverse=True)) + r")\b") if users else None

    def clean(s: str) -> str:
        s = IP.sub(lambda m: p(m.group(0), "ip"), s or "")
        return rx.sub(lambda m: p(m.group(1), "user"), s) if rx else s

    out = []
    for a in alerts:
        d = asdict(a)
        d["entity"] = clean(a.entity)
        d["why"] = clean(a.why)
        d["evidence"] = [clean(x) for x in a.evidence]
        d["ts"] = a.ts.isoformat() if a.ts else None
        out.append(d)
    return out


def analyst_summary(inc: List[Dict], lang: str = "en") -> str:
    if not inc:
        return "No incidents found." if lang == "en" else "Koi waqia nahi mila."
    lines = []
    for x in inc[:10]:
        a = x["alerts"][0]
        kinds = ", ".join((URDU_KIND.get(k, k) if lang == "ur" else k.replace("_", " ")) for k in x["kinds"])
        when = f"{x['start']:%d %b %H:%M}" if x["start"] else "?"
        if lang == "ur":
            lines.append(
                f"{x['id']} (score {x['score']}): {kinds}; {', '.join(x['entities'])}; {when} se. "
                f"Pehla qadam: {checklist(a.kind)[0]}."
            )
        else:
            lines.append(
                f"{x['id']} (score {x['score']}): {kinds} involving {', '.join(x['entities'])} from {when}. "
                f"First step: {checklist(a.kind)[0]}."
            )
    head = (
        f"{len(inc)} incidents; the highest scored {inc[0]['score']}."
        if lang == "en"
        else f"{len(inc)} waqiat; sab se zyada score {inc[0]['score']}."
    )
    return head + "\n" + "\n".join(lines)


def daily(alerts: List[Alert]) -> List[Dict]:
    by = defaultdict(Counter)
    for a in alerts:
        if a.ts:
            by[a.ts.date().isoformat()][a.severity] += 1
    return [{"day": d, "HIGH": c["HIGH"], "MEDIUM": c["MEDIUM"], "LOW": c["LOW"]} for d, c in sorted(by.items())]


def drift(old: List[Event], new: List[Event]) -> Dict:
    """How far the log mix moved between two periods (Jensen-Shannon on templates); high means retrain or retune."""
    a, b = templates(old), templates(new)
    keys = set(a) | set(b)
    na, nb = sum(a.values()) or 1, sum(b.values()) or 1

    def kl(p, q):
        return sum(p[k] * math.log2(p[k] / q[k]) for k in keys if p[k] > 0)

    P = {k: a[k] / na for k in keys}
    Q = {k: b[k] / nb for k in keys}
    M = {k: (P[k] + Q[k]) / 2 for k in keys}
    js = (kl(P, M) + kl(Q, M)) / 2 if keys else 0.0
    newt = [k for k in b if k not in a]
    return {
        "js_divergence": round(js, 3),
        "new_templates": len(newt),
        "examples": newt[:5],
        "verdict": "large change: review detectors" if js > 0.3 else "small change",
    }


def dashboard(alerts: List[Alert], title: str = "Log triage") -> str:
    rows = daily(alerts)
    top = max((r["HIGH"] + r["MEDIUM"] + r["LOW"] for r in rows), default=1) or 1
    bars = []
    for i, r in enumerate(rows):
        x, y0 = 60 + i * 46, 220
        for sev, col in (("LOW", GREEN), ("MEDIUM", YELLOW), ("HIGH", RED)):
            h = 180 * r[sev] / top
            bars.append(f'<rect x="{x}" y="{y0 - h:.0f}" width="30" height="{h:.0f}" fill="{col}"/>')
            y0 -= h
        bars.append(f'<text x="{x}" y="238" font-size="10">{r["day"][5:]}</text>')
    kinds = Counter(a.kind for a in alerts)
    table = "".join(
        f"<tr><td>{k}</td><td>{n}</td><td>{ATTACK.get(k.split(':')[0], ('', ''))[0]}</td></tr>"
        for k, n in kinds.most_common()
    )
    w = max(300, 80 + 46 * len(rows))
    return (
        f"<!doctype html><meta charset='utf-8'><title>{title}</title><body style='font-family:sans-serif;"
        f"max-width:900px;margin:2em auto'><h1 style='color:{BLUE}'>{title}</h1><p>{len(alerts)} alerts. Red high, "
        f"yellow medium, green low.</p><svg width='{w}' height='250'>{''.join(bars)}</svg><table border='1' "
        f"cellpadding='4' style='border-collapse:collapse'><tr><th>Kind</th><th>Count</th><th>ATT&amp;CK</th></tr>"
        f"{table}</table></body>"
    )


def to_case(incident: Dict) -> Dict:
    """An incident as a SOCSentry case: title, severity, entities, timeline and evidence."""
    a = incident["alerts"]
    return {
        "title": f"{incident['id']}: {', '.join(incident['kinds'])}",
        "severity": max(x.severity for x in a),
        "score": incident["score"],
        "entities": incident["entities"],
        "techniques": incident["techniques"],
        "timeline": [{"ts": x.ts.isoformat() if x.ts else None, "event": x.why, "host": x.host} for x in a],
        "evidence": [line for x in a for line in x.evidence][:20],
        "source": "logtriage",
        "next_steps": checklist(a[0].kind),
    }


def client_report(alerts: List[Alert], business: str = "your business", lang: str = "en") -> str:
    """Plain words for a small client: what happened, what it means, what to do."""
    hi = [a for a in alerts if a.severity == "HIGH"]
    if lang == "ur":
        s = [f"{business} ke systems ki jaanch: {len(alerts)} cheezein milin, {len(hi)} zaroori."]
        s += [f"- {URDU_KIND.get(a.kind, a.kind)} ({a.entity}): {checklist(a.kind)[0]}" for a in hi[:5]]
        s.append("Koi account band ya block karna aap ka faisla hai; hum sirf mashwara dete hain.")
    else:
        s = [f"Security check for {business}: {len(alerts)} findings, {len(hi)} need attention now."]
        s += [f"- {a.kind.replace('_', ' ')} ({a.entity}): {checklist(a.kind)[0]}" for a in hi[:5]]
        s.append("Blocking or locking anything is your decision; this report only advises.")
    return "\n".join(s)
