from analysis import parse_logs,baseline_flags
def test_parse_fields():
    assert parse_logs("host=lab-1 event=failed_login count=7")[0]["fields"]["host"]=="lab-1"
def test_failed_login_flag():
    assert baseline_flags(parse_logs("host=lab-1 event=failed_login count=7"))[0]["flag"]=="repeated_failed_login"
def test_low_count_not_flagged():
    assert baseline_flags(parse_logs("host=lab-1 event=failed_login count=2"))==[]
