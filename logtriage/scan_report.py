"""Report for raw-log findings, in English or Roman Urdu, plus an optional local-model summary that is checked.

The table and the evidence come straight from the findings. If a local model writes a summary, every IP address
and number in it is compared with the findings; anything the logs do not contain is listed under "Check" so the
reader knows not to trust it.
"""

from __future__ import annotations

import re
from typing import Callable, List, Optional

from .rawlogs import Finding

KIND = {
    "ssh_brute_force": ("SSH password guessing", "SSH password guess karne ki koshish"),
    "ssh_login_after_brute_force": ("SSH login AFTER password guessing", "Password guessing ke BAAD login ho gaya"),
    "web_attack": ("Attack on the website", "Website pe hamla"),
    "sudo_failure": ("Refused admin (sudo) attempt", "Admin (sudo) ki nakaam koshish"),
}
NEXT = {
    "ssh_login_after_brute_force": (
        "Check who used that account at that time; if it was not them, change the "
        "password, remove unknown SSH keys and review the server.",
        "Pata karein us waqt account kis ne istemal kiya; agar woh khud nahi tha to "
        "password badlein, anjaan SSH keys hatayein aur server ka jaiza lein.",
    ),
    "ssh_brute_force": (
        "Use SSH keys instead of passwords and consider blocking the IP (fail2ban).",
        "Password ki jagah SSH key istemal karein aur IP block karne pe ghaur karein (fail2ban).",
    ),
    "web_attack": (
        "Check whether any attack request succeeded; patch the app and block the IP if it continues.",
        "Dekhein koi hamla kamyab to nahi hua; app update karein aur jari rahe to IP block karein.",
    ),
    "sudo_failure": ("Ask the user whether it was them.", "User se poochein ke kya ye woh khud the."),
}


def markdown(
    findings: List[Finding], lang: str = "en", summary: Optional[str] = None, unsupported: Optional[List[str]] = None
) -> str:
    ur = lang == "ur-roman"
    i = 1 if ur else 0
    out = ["# " + ("Server logs ki report" if ur else "Server log report"), ""]
    if not findings:
        out.append("Koi mashkook cheez nahi mili." if ur else "Nothing suspicious found.")
        return "\n".join(out) + "\n"
    out += [
        "| # | " + ("Kya" if ur else "What") + " | IP / user | " + ("Khatra" if ur else "Priority") + " |",
        "|---|---|---|---|",
    ]
    for n, f in enumerate(findings, 1):
        out.append(f"| {n} | {KIND.get(f.kind, (f.kind, f.kind))[i]} | {f.entity} | {f.severity} ({f.score}) |")
    for n, f in enumerate(findings, 1):
        out += (
            [
                "",
                f"## {n}. {KIND.get(f.kind, (f.kind, f.kind))[i]}: {f.entity}",
                "",
                f.why,
                "",
                ("Score: " + " + ".join(f"{k} {v}" for k, v in f.parts.items() if v) + f" = {f.score}"),
                "",
                ("**Saboot (log lines):**" if ur else "**Evidence (log lines):**"),
                "```",
            ]
            + f.lines
            + [
                "```",
                "",
                ("**Agla qadam:** " if ur else "**Next step:** ") + NEXT.get(f.kind, ("Review.", "Jaiza lein."))[i],
            ]
        )
    if summary:
        out += ["", "## " + ("Model ka khulasa" if ur else "Model summary"), "", summary]
        if unsupported:
            out += [
                "",
                ("**Check:** ye cheezein logs mein nahi mili: " if ur else "**Check:** not found in the logs: ")
                + ", ".join(unsupported),
            ]
    out += [
        "",
        (
            "Score jaanch ki tarteeb hai, hamle ka imkaan (probability) nahi. Koi qadam insaan ki manzoori ke "
            "baghair nahi."
            if ur
            else "Scores are a review order, not a probability of compromise. No action "
            "is taken without a person's approval."
        ),
    ]
    return "\n".join(out) + "\n"


def unsupported_tokens(summary: str, findings: List[Finding]) -> List[str]:
    known = " ".join(
        [f.entity for f in findings]
        + [f.why for f in findings]
        + [l for f in findings for l in f.lines]
        + [str(f.score) for f in findings]
    )
    toks = set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", summary)) | set(re.findall(r"\b\d+\b", summary))
    return sorted(t for t in toks if t not in known)


def model_summary(findings: List[Finding], ask: Callable[[str, str, str], str], model: str, lang: str = "en"):
    facts = "\n".join(f"- {f.kind} {f.entity} score {f.score}: {f.why}" for f in findings)
    system = (
        "You summarise security findings for a small-business owner in 3 sentences, in "
        + ("Roman Urdu" if lang == "ur-roman" else "English")
        + ". Use only the facts given. Do not add IPs, numbers or attacks that are not listed."
    )
    text = ask(model, system, facts)
    return text, unsupported_tokens(text, findings)
