"""Raw server logs in, findings with evidence out. For a small business with one server and no SIEM.

Reads the two logs almost every Linux web server has:
- auth.log / secure (OpenSSH, sudo)
- web access logs in the Combined Log Format (nginx, Apache)

Detection is deterministic and every finding lists the exact log lines (file and line number) it rests on, so an
analyst can check it in seconds. Nothing is labelled by hand: unlike the CSV demo, no input column says what is
suspicious.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import unquote_plus

SSH_FAIL = re.compile(
    r"sshd\[\d+\]: (?:Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+)|"
    r"Invalid user (?P<iuser>\S*)) from (?P<ip>[\d.:a-fA-F]+)"
)
SSH_OK = re.compile(
    r"sshd\[\d+\]: Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[\d.:a-fA-F]+)"
)
SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$")
SUDO_FAIL = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : .*(?:incorrect password attempts|NOT in sudoers)")
ACCESS = re.compile(
    r'^(?P<ip>[\d.:a-fA-F]+) \S+ \S+ \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)'
    r'[^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "[^"]*" "(?P<agent>[^"]*)")?'
)

WEB_ATTACK = [
    (
        "sql_injection",
        re.compile(
            r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+\d+=\d+|'\s*or\s*'|sleep\(\d+\)|"
            r"information_schema|--\s*$)",
            re.I,
        ),
    ),
    ("path_traversal", re.compile(r"(\.\./|\.\.\\|/etc/passwd|win\.ini)", re.I)),
    ("xss", re.compile(r"(<script|javascript:|onerror=|onload=)", re.I)),
    ("command_injection", re.compile(r"(;|\|\||&&)\s*(cat|wget|curl|bash|sh|nc)\b|\$\(", re.I)),
]
SENSITIVE = re.compile(
    r"/(\.env|\.git/|wp-config\.php|phpmyadmin|\.aws/|config\.json|backup\.(zip|sql|tar)|"
    r"server-status|actuator/|\.DS_Store)",
    re.I,
)
SCANNERS = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei)", re.I)
PRIVATE = re.compile(r"^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|::1$)")


@dataclass
class Finding:
    kind: str
    entity: str  # usually the source IP
    score: int
    why: str
    lines: List[str] = field(default_factory=list)  # "file:line: text"
    parts: Dict[str, int] = field(default_factory=dict)

    @property
    def severity(self) -> str:
        return "HIGH" if self.score >= 70 else "MEDIUM" if self.score >= 40 else "LOW"


def _ref(path: str, n: int, line: str) -> str:
    return f"{Path(path).name}:{n}: {line.strip()[:220]}"


def kind_of(path: str, first_lines: List[str]) -> Optional[str]:
    sample = "\n".join(first_lines[:20])
    if ACCESS.search(sample):
        return "access"
    if "sshd[" in sample or "sudo" in sample or "pam_unix" in sample:
        return "auth"
    return None


def scan_auth(path: str, lines: List[str], brute_min: int = 10) -> List[Finding]:
    fails: Dict[str, List] = defaultdict(list)
    users: Dict[str, set] = defaultdict(set)
    oks: Dict[str, List] = defaultdict(list)
    sudo: List = []
    out: List[Finding] = []
    for n, line in enumerate(lines, 1):
        m = SSH_FAIL.search(line)
        if m:
            fails[m["ip"]].append((n, line))
            users[m["ip"]].add(m["user"] or m["iuser"] or "?")
            continue
        m = SSH_OK.search(line)
        if m:
            oks[m["ip"]].append((n, line, m["user"]))
            continue
        m = SUDO_FAIL.search(line)
        if m:
            out.append(
                Finding(
                    "sudo_failure",
                    m["user"],
                    45,
                    f"sudo refused for {m['user']}",
                    [_ref(path, n, line)],
                    {"sudo refused": 45},
                )
            )
            continue
        m = SUDO.search(line)
        if m:
            sudo.append((n, line, m["user"], m["cmd"]))
            continue
    for ip, fl in fails.items():
        after = [o for o in oks.get(ip, []) if o[0] > fl[0][0]]
        if len(fl) < brute_min:
            # a few failures then a login as the same single user is usually the owner mistyping
            if not after or (len(users[ip]) == 1 and after[0][2] in users[ip]) or len(fl) < 3:
                continue
        parts = {
            "failed logins": min(40, 10 + len(fl)),
            "usernames tried": min(15, 3 * len(users[ip])),
            "public source": 0 if PRIVATE.match(ip) else 10,
            "login after failures": 35 if after else 0,
        }
        why = f"{len(fl)} failed SSH logins from {ip} for {len(users[ip])} username(s)"
        if after:
            why += f", then a successful login as {after[0][2]}"
        ev = [_ref(path, n, l) for n, l in fl[:3]] + ([_ref(path, after[0][0], after[0][1])] if after else [])
        if after:
            later = [x for x in sudo if x[2] == after[0][2] and x[0] > after[0][0]]
            if later:
                parts["admin command after that login"] = 10
                why += f"; that account then ran sudo: {later[0][3][:80]}"
                ev.append(_ref(path, later[0][0], later[0][1]))
        out.append(
            Finding(
                "ssh_brute_force" if not after else "ssh_login_after_brute_force",
                ip,
                min(100, sum(parts.values())),
                why,
                ev,
                parts,
            )
        )
    return out


def scan_access(path: str, lines: List[str], scan_min: int = 20) -> List[Finding]:
    by_ip: Dict[str, Dict] = defaultdict(
        lambda: {"req": 0, "4xx": 0, "attacks": defaultdict(list), "sensitive": [], "scanner": [], "ok_attack": []}
    )
    for n, line in enumerate(lines, 1):
        m = ACCESS.search(line)
        if not m:
            continue
        s = by_ip[m["ip"]]
        s["req"] += 1
        status = int(m["status"])
        if 400 <= status < 500:
            s["4xx"] += 1
        path_ = unquote_plus(m["path"])
        for kind, rx in WEB_ATTACK:
            if rx.search(path_):
                s["attacks"][kind].append((n, line))
                if status < 400:
                    s["ok_attack"].append((n, line))
        if SENSITIVE.search(path_):
            s["sensitive"].append((n, line, status))
        if m["agent"] and SCANNERS.search(m["agent"]):
            s["scanner"].append((n, line))
    out = []
    for ip, s in by_ip.items():
        n_att = sum(len(v) for v in s["attacks"].values())
        leaked = [x for x in s["sensitive"] if x[2] == 200]
        if not (n_att or s["sensitive"] or s["scanner"] or s["4xx"] >= scan_min):
            continue
        parts = {
            "attack patterns": min(30, 10 * len(s["attacks"]) + min(10, n_att)),
            "sensitive paths": min(15, 5 * len(s["sensitive"])),
            "scanner tool": 10 if s["scanner"] else 0,
            "error burst": 10 if s["4xx"] >= scan_min else 0,
            "attack got 2xx/3xx": 25 if s["ok_attack"] else 0,
            "sensitive file served (200)": 45 if leaked else 0,
        }  # .env, .git, backups hold passwords
        kinds = ", ".join(sorted(s["attacks"])) or "probing"
        why = f"{s['req']} requests from {ip}: {kinds}"
        if s["sensitive"]:
            why += f"; {len(s['sensitive'])} request(s) for sensitive paths"
        if leaked:
            why += f" ({len(leaked)} answered 200)"
        if s["ok_attack"]:
            why += f"; {len(s['ok_attack'])} attack request(s) were NOT refused"
        ev_src = (
            s["ok_attack"][:2]
            + [(n, l) for n, l, _ in leaked[:2]]
            + [x for v in s["attacks"].values() for x in v[:1]]
            + [(n, l) for n, l, _ in s["sensitive"][:1]]
            + s["scanner"][:1]
        )
        seen, ev = set(), []
        for n, l in ev_src:
            if n not in seen:
                seen.add(n)
                ev.append(_ref(path, n, l))
        out.append(Finding("web_attack", ip, min(100, sum(parts.values())), why, ev[:5], parts))
    return out


def scan_files(paths: List[str]) -> List[Finding]:
    found: List[Finding] = []
    for p in paths:
        lines = Path(p).read_text(encoding="utf-8", errors="replace").splitlines()
        k = kind_of(p, lines)
        if k == "auth":
            found += scan_auth(p, lines)
        elif k == "access":
            found += scan_access(p, lines)
        else:
            raise ValueError(f"{p}: not recognised as auth.log or a web access log")
    # the same IP seen in both logs is one story: say so
    ips = defaultdict(set)
    for f in found:
        ips[f.entity].add(f.kind)
    for f in found:
        if len(ips[f.entity]) > 1:
            f.parts["seen in both logs"] = 10
            f.score = min(100, f.score + 10)
            f.why += " (same IP also in the other log)"
    return sorted(found, key=lambda f: -f.score)
