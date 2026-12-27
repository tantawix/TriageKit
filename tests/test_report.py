"""Report writer: column order, status values, N/A and formula neutralisation."""
import report


def read_rows(path):
    return report.read_report(path)


def base_row(**overrides):
    row = {
        "ioc": "203[.]0[.]113[.]45",
        "ioc_raw": "203.0.113.45",
        "ioc_type": "ip",
        "status": "ok",
        "source": "lab_intel_file",
        "score": 85,
        "report_count": 42,
        "country": "ZZ",
        "usage_type": "Data Center",
        "checked_at_utc": "2026-03-12T12:00:00Z",
        "ssh_failed_logins": 6,
        "signin_failed_logins": 2,
        "distinct_users": 4,
        "pattern": "few attempts per user, many users",
        "success_after": "no",
        "allowlisted": "no",
        "first_seen": "auth.log",
        "note": "synthetic offline lab value",
    }
    row.update(overrides)
    return row


def test_header_and_column_order_are_fixed(tmp_path):
    path = tmp_path / "report.csv"
    report.write_report(path, [base_row()])
    header = path.read_text(encoding="utf-8").splitlines()[0]
    assert header == ",".join(report.REPORT_FIELDS)
    assert report.REPORT_FIELDS[0] == "ioc"
    assert "status" in report.REPORT_FIELDS


def test_a_failed_record_keeps_its_row_with_a_status_and_na(tmp_path):
    path = tmp_path / "report.csv"
    rows = [base_row(status="error_auth", score=None, report_count=None, country=None,
                     usage_type=None, note="HTTP 401: the API key was rejected")]
    assert report.write_report(path, rows) == 1
    written = read_rows(path)[0]
    assert written["status"] == "error_auth"
    assert written["score"] == "N/A"
    assert written["country"] == "N/A"
    assert "401" in written["note"]


def test_formula_like_cells_are_neutralised(tmp_path):
    path = tmp_path / "report.csv"
    report.write_report(path, [
        base_row(ioc="=SUM(1+2)"),
        base_row(ioc="+1+2"),
        base_row(ioc="-2+3"),
        base_row(ioc="@SUM(A1)"),
    ])
    written = [row["ioc"] for row in read_rows(path)]
    assert written == ["'=SUM(1+2)", "'+1+2", "'-2+3", "'@SUM(A1)"]


def test_missing_value_is_written_as_a_visible_na(tmp_path):
    path = tmp_path / "report.csv"
    report.write_report(path, [base_row(first_seen="", note=None)])
    written = read_rows(path)[0]
    assert written["first_seen"] == "N/A"
    assert written["note"] == "N/A"


def test_neutralise_leaves_normal_text_alone():
    assert report.neutralise("203[.]0[.]113[.]45") == "203[.]0[.]113[.]45"
    assert report.neutralise("=1+1") == "'=1+1"
