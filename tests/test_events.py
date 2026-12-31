import json
from pathlib import Path

from logtriage import events as E
from logtriage.events_cli import main

X = Path(__file__).resolve().parents[1] / "examples" / "more"


def test_formats_and_reading():
    assert E.detect_format((X / "ufw.log").read_text()) == "firewall"
    assert E.detect_format((X / "windows_security.csv").read_text()) == "windows"
    assert E.detect_format((X / "auth_more.log").read_text()) == "syslog"
    assert E.detect_format('{"msg": "x"}\n{"msg": "y"}') == "json"
    w = E.read_events(X / "windows_security.csv")
    assert [e.kind for e in w][:3] == ["account_created", "added_to_admin_group", "audit_log_cleared"]
    f = E.read_events(X / "ufw.log")
    assert f[0].ip == "192.0.2.44" and f[0].extra["port"] == "20"


def test_detections_and_techniques():
    ev = E.read_events(X / "auth_more.log") + E.read_events(X / "ufw.log") + E.read_events(X / "windows_security.csv")
    al = E.detect(ev)
    kinds = {a.kind for a in al}
    assert {"password_spraying", "odd_login", "new_admin", "account_created", "audit_log_cleared", "port_scan"} <= kinds
    spray = next(a for a in al if a.kind == "password_spraying")
    assert spray.entity == "203.0.113.9" and spray.technique.startswith("T1110.003")
    odd = next(a for a in al if a.kind == "odd_login")
    assert "23:40" in odd.why and "new address" in odd.why
    assert (
        E.template("Failed password for bob from 1.2.3.4 port 22 ssh2")
        == "Failed password for <USER> from <IP> port <NUM> ssh2"
    )


def test_sigma_incidents_feedback_impact():
    ev = E.read_events(X / "windows_security.csv")
    rule = E.load_sigma((X / "sigma_new_admin.yml").read_text())
    hits = E.sigma_match(rule, ev)
    assert len(hits) == 1 and hits[0].score == 75
    al = E.detect(ev)
    inc = E.incidents(al)
    assert inc[0]["entities"] and len(inc) == 1 and inc[0]["score"] >= 90
    kept = E.apply_feedback(al, [{"kind": "account_created", "entity": "tempadmin", "verdict": "false_positive"}])
    assert all(a.kind != "account_created" for a in kept)
    before = {a.kind: a.score for a in kept}
    after = {a.kind: a.score for a in E.impact(kept, {"dc01": 5})}
    assert after["new_admin"] > before["new_admin"]
    assert "person's decision" in E.checklist("new_admin")[-1]


def test_share_reports_drift_cli(tmp_path):
    ev = E.read_events(X / "auth_more.log")
    al = E.detect(ev)
    sh = json.dumps(E.pseudonymise(al))
    assert "203.0.113.9" not in sh and "alice" not in sh
    assert "waqia" in E.analyst_summary(E.incidents(al), "ur") or "waqiat" in E.analyst_summary(E.incidents(al), "ur")
    assert "your decision" in E.client_report(al, "Corner Shop")
    d = E.drift(ev, E.read_events(X / "ufw.log"))
    assert d["js_divergence"] > 0.3 and d["new_templates"] > 0
    assert E.RED in E.dashboard(al)
    case = E.to_case(E.incidents(al)[0])
    assert case["source"] == "logtriage" and case["timeline"]
    out = tmp_path / "o"
    assert (
        main(
            [
                str(X / "auth_more.log"),
                str(X / "windows_security.csv"),
                "--sigma",
                str(X),
                "--share",
                "--client",
                "Shop",
                "--baseline",
                str(X / "ufw.log"),
                "--lang",
                "ur",
                "--out",
                str(out),
            ]
        )
        == 0
    )
    for n in ("cases.json", "dashboard.html", "shareable.json", "client_report.txt", "drift.json", "templates.json"):
        assert (out / n).exists()
