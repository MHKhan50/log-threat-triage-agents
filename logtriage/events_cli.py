"""python -m logtriage.events_cli FILES... [--sigma rules/] [--decisions d.json] [--assets a.json] [--share]
[--client "Shop name"] [--lang en|ur] [--baseline old.log] [--out out]

Reads syslog, JSON lines, CSV, Windows Security exports and ufw/iptables logs; read-only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import events as E


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="logtriage.events_cli")
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--sigma", type=Path, help="a Sigma .yml file or a folder of them")
    ap.add_argument("--decisions", type=Path, help="past analyst verdicts (JSON list)")
    ap.add_argument("--assets", type=Path, help='asset importance 1-5, e.g. {"db01": 5}')
    ap.add_argument("--baseline", type=Path, help="older log of the same system, to measure drift")
    ap.add_argument("--share", action="store_true", help="also write findings with IPs and users pseudonymised")
    ap.add_argument("--client", help="also write a plain report for this small business")
    ap.add_argument("--lang", default="en", choices=["en", "ur"])
    ap.add_argument("--out", type=Path, default=Path("out"))
    a = ap.parse_args(argv)
    try:
        events = [e for f in a.files for e in E.read_events(f)]
    except (OSError, ValueError) as e:
        sys.exit(f"logtriage: {e}")
    alerts = E.detect(events)
    if a.sigma:
        rules = sorted(a.sigma.glob("*.yml")) if a.sigma.is_dir() else [a.sigma]
        for r in rules:
            alerts += E.sigma_match(E.load_sigma(r.read_text(encoding="utf-8")), events)
    if a.decisions:
        alerts = E.apply_feedback(alerts, json.loads(a.decisions.read_text(encoding="utf-8")))
    if a.assets:
        alerts = E.impact(alerts, json.loads(a.assets.read_text(encoding="utf-8")))
    inc = E.incidents(alerts)
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "summary.txt").write_text(E.analyst_summary(inc, a.lang), encoding="utf-8")
    (a.out / "cases.json").write_text(json.dumps([E.to_case(x) for x in inc], indent=1), encoding="utf-8")
    (a.out / "daily.json").write_text(json.dumps(E.daily(alerts), indent=1), encoding="utf-8")
    (a.out / "dashboard.html").write_text(E.dashboard(alerts), encoding="utf-8")
    top = E.templates(events).most_common(30)
    (a.out / "templates.json").write_text(json.dumps(top, indent=1), encoding="utf-8")
    if a.share:
        (a.out / "shareable.json").write_text(json.dumps(E.pseudonymise(alerts), indent=1), encoding="utf-8")
    if a.client:
        (a.out / "client_report.txt").write_text(E.client_report(alerts, a.client, a.lang), encoding="utf-8")
    if a.baseline:
        d = E.drift(E.read_events(a.baseline), events)
        (a.out / "drift.json").write_text(json.dumps(d, indent=1), encoding="utf-8")
    print(E.analyst_summary(inc, a.lang))
    print(f"\n{len(events)} events, {len(alerts)} alerts, {len(inc)} incidents; written to {a.out}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
