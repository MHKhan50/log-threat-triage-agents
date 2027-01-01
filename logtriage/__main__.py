"""python -m logtriage scan /var/log/auth.log /var/log/nginx/access.log [--lang ur-roman] [--out report.md]"""

import argparse
import json
import sys

from .rawlogs import scan_files
from .scan_report import markdown, model_summary


def main(argv=None):
    ap = argparse.ArgumentParser(prog="logtriage", description="Triage raw server logs; read-only.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan auth.log and/or web access logs")
    s.add_argument("files", nargs="+")
    s.add_argument("--lang", default="en", choices=["en", "ur-roman"])
    s.add_argument("--out")
    s.add_argument("--json", action="store_true", help="print findings as JSON")
    s.add_argument("--model", help="add a local Ollama summary, e.g. llama3.1:8b (checked against the logs)")
    s.add_argument("--code-scan", help="MÜHENDİS scan JSON (muhendis scan --json): match attacks with weak code")
    a = ap.parse_args(argv)
    try:
        findings = scan_files(a.files)
    except (OSError, ValueError) as e:
        sys.exit(f"logtriage: {e}")
    if a.json:
        print(json.dumps([dict(f.__dict__, severity=f.severity) for f in findings], indent=2))
        return
    summary = unsupported = None
    if a.model and findings:
        from .ollama import ask

        summary, unsupported = model_summary(findings, ask, a.model, a.lang)
    text = markdown(findings, a.lang, summary, unsupported)
    if a.code_scan:
        from . import codescan

        code = codescan.load(a.code_scan)
        text += codescan.markdown(codescan.link(findings, code), code)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    print(text)


if __name__ == "__main__":
    main()
