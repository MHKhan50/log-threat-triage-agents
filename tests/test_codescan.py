import json

from logtriage import codescan
from logtriage.__main__ import main
from logtriage.rawlogs import Finding

CODE = [{"file": "app/db.py", "line": 12, "rule": "S-sql", "severity": "high", "message": "SQL built from a string"},
        {"file": "app/util.py", "line": 3, "rule": "S-md5", "severity": "medium", "message": "weak hash"}]


def test_sql_attack_meets_sql_weakness():
    f = Finding("web_attack", "203.0.113.9", 80, "40 requests from 203.0.113.9: sql_injection",
                ["access.log:5: GET /?id=1' or '1'='1"], {"attack patterns": 30})
    pairs = codescan.link([f], CODE)
    assert [p["code"] for p in pairs] == ["app/db.py:12"]
    md = codescan.markdown(pairs, CODE)
    assert "app/db.py:12" in md and "not proof" in md


def test_no_match():
    f = Finding("brute_force", "198.51.100.2", 60, "failed ssh logins", [], {})
    assert codescan.link([f], CODE) == []


def test_command_adds_section(tmp_path, capsys):
    log = tmp_path / "access.log"
    lines = [f'203.0.113.9 - - [01/Jan/2027:10:00:{i:02d} +0000] "GET /item?id=1%27%20or%20%271%27=%271 HTTP/1.1" '
             '200 512 "-" "sqlmap/1.7"' for i in range(25)]
    log.write_text("\n".join(lines) + "\n")
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps(CODE))
    main(["scan", str(log), "--code-scan", str(scan)])
    out = capsys.readouterr().out
    assert "Logs and code together" in out and "app/db.py:12" in out
