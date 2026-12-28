from pathlib import Path

import pytest

from logtriage.__main__ import main
from logtriage.rawlogs import scan_access, scan_auth, scan_files
from logtriage.scan_report import markdown, model_summary, unsupported_tokens

EX = Path(__file__).resolve().parents[1] / "examples"
AUTH, ACCESS = str(EX / "auth.log"), str(EX / "access.log")


@pytest.fixture
def found():
    return {(f.kind, f.entity): f for f in scan_files([AUTH, ACCESS])}


def test_brute_force_then_login_then_sudo_is_top(found):
    f = found[("ssh_login_after_brute_force", "185.220.101.45")]
    assert f.severity == "HIGH" and "login after failures" in f.parts and "admin command after that login" in f.parts
    assert any("Accepted password for deploy" in line for line in f.lines)
    assert any("wget" in line for line in f.lines)


def test_owner_mistyping_then_key_login_is_not_flagged(found):
    assert not any(e == "203.0.113.9" for _, e in found)


def test_search_engine_crawler_is_not_flagged(found):
    assert not any(e == "66.249.66.1" for _, e in found)


def test_sql_injection_that_got_200_is_called_out(found):
    f = found[("web_attack", "45.155.205.233")]
    assert f.parts["attack got 2xx/3xx"] == 25 and f.parts["scanner tool"] == 10
    assert 'UNION%20SELECT%201,2,3 HTTP/1.1" 200' in f.lines[0]


def test_leaked_env_file_is_high(found):
    f = found[("web_attack", "185.220.101.45")]
    assert f.parts["sensitive file served (200)"] == 45 and f.severity == "HIGH"
    assert f.parts["seen in both logs"] == 10


def test_sudo_refusal(found):
    assert found[("sudo_failure", "intern")].score == 45


def test_scores_are_the_sum_of_their_parts(found):
    for f in found.values():
        assert f.score == min(100, sum(f.parts.values()))


def test_every_finding_cites_real_lines(found):
    text = {AUTH: Path(AUTH).read_text().splitlines(), ACCESS: Path(ACCESS).read_text().splitlines()}
    for f in found.values():
        for ref in f.lines:
            name, n, rest = ref.split(":", 2)
            src = text[AUTH if name == "auth.log" else ACCESS]
            assert src[int(n) - 1].strip().startswith(rest.strip()[:60])


def test_threshold_and_unknown_file(tmp_path):
    few = [f"Dec 1 00:00:0{i} h sshd[1]: Failed password for root from 8.8.8.8 port 1 ssh2" for i in range(5)]
    assert scan_auth("a.log", few) == [] and len(scan_auth("a.log", few, brute_min=5)) == 1
    p = tmp_path / "x.log"
    p.write_text("hello\nworld\n")
    with pytest.raises(ValueError):
        scan_files([str(p)])
    assert scan_access("a.log", ['1.2.3.4 - - [1/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"']) == []


def test_model_summary_is_checked_against_the_logs(found):
    fs = list(found.values())
    fake = lambda model, system, facts: "185.220.101.45 logged in. Also 10.9.9.9 attacked 3 times."
    text, bad = model_summary(fs, fake, "m")
    assert "10.9.9.9" in bad and "185.220.101.45" not in bad
    md = markdown(fs, "en", text, bad)
    assert "**Check:** not found in the logs: " in md and "10.9.9.9" in md.split("**Check:**")[1]
    assert unsupported_tokens("score 100", fs) == []


def test_cli_roman_urdu_report(tmp_path, capsys):
    out = tmp_path / "r.md"
    main(["scan", AUTH, ACCESS, "--lang", "ur-roman", "--out", str(out)])
    text = out.read_text()
    assert "Password guessing ke BAAD login ho gaya" in text and "manzoori" in text
