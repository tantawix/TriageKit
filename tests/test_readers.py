"""Reader tests: one known input per format, including the bad cases."""
import json

import pytest

import readers


def test_ssh_log_reads_both_failed_password_formats(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Mar 10 08:01:12 web01 sshd[1201]: Failed password for root from 203.0.113.45 port 51122 ssh2\n"
        "Mar 10 08:01:19 web01 sshd[1205]: Failed password for invalid user test from 203.0.113.45 port 51138 ssh2\n"
        "Mar 10 08:04:20 web01 sshd[1233]: Accepted password for deploy from 198.51.100.7 port 50211 ssh2\n"
        "Mar 10 08:05:00 web01 sshd[1234]: Server build 9.6.400.1 started\n",
        encoding="utf-8",
    )
    events = readers.read_ssh_log(log)
    assert len(events) == 3
    assert [event["event"] for event in events] == ["failed", "failed", "accepted"]
    assert events[0]["user"] == "root"
    assert events[1]["user"] == "test"          # "invalid user " prefix removed
    assert events[2]["ip"] == "198.51.100.7"
    assert events[2]["line"] == 3


def test_ssh_log_empty_file_returns_no_events(tmp_path):
    log = tmp_path / "empty.log"
    log.write_text("", encoding="utf-8")
    assert readers.read_ssh_log(log) == []


def test_ssh_log_missing_file_raises_clear_error(tmp_path):
    with pytest.raises(readers.ToolkitError) as error:
        readers.read_ssh_log(tmp_path / "does-not-exist.log")
    assert "not found" in str(error.value)


def test_signin_csv_converts_a_number_stored_as_text(tmp_path):
    csv_path = tmp_path / "signins.csv"
    csv_path.write_text(
        "timestamp,user,src_ip,result,failed_count\n"
        "2026-03-10T08:01:12Z,sara,203.0.113.45,Failure,7\n",
        encoding="utf-8",
    )
    records, bad = readers.read_signins_csv(csv_path)
    assert bad == []
    assert records[0]["reported_failed_count"] == 7
    assert isinstance(records[0]["reported_failed_count"], int)
    assert records[0]["result_normalised"] == "failure"


def test_signin_csv_keeps_a_bad_row_instead_of_dropping_it(tmp_path):
    csv_path = tmp_path / "signins.csv"
    csv_path.write_text(
        "timestamp,user,src_ip,result\n"
        "2026-03-12T09:00:01Z,alice,198.51.100.20,Failure\n"
        "2026-03-12T09:09:00Z,leo,203.0.113.9,\n",
        encoding="utf-8",
    )
    records, bad = readers.read_signins_csv(csv_path)
    assert len(records) == 1
    assert len(bad) == 1
    assert "result" in bad[0]["error"]


def test_alerts_json_missing_ip_shows_na(tmp_path):
    alerts_path = tmp_path / "alerts.json"
    alerts_path.write_text(json.dumps([
        {"alert_id": "A-1003", "title": "Suspicious PowerShell", "severity": "High",
         "entities": {"host": "WS-LAB-01"}},
    ]), encoding="utf-8")
    alerts, bad = readers.read_alerts_json(alerts_path)
    assert bad == []
    assert alerts[0]["ip"] == "N/A"
    assert alerts[0]["host"] == "WS-LAB-01"


def test_alerts_json_invalid_file_raises_clear_error(tmp_path):
    alerts_path = tmp_path / "alerts.json"
    alerts_path.write_text("{not json", encoding="utf-8")
    with pytest.raises(readers.ToolkitError) as error:
        readers.read_alerts_json(alerts_path)
    assert "Invalid JSON" in str(error.value)


def test_alerts_jsonl_reads_one_object_per_line(tmp_path):
    path = tmp_path / "alerts.jsonl"
    path.write_text(
        '{"alert_id": "A-2001", "title": "Impossible travel", "entities": {"ip": "203.0.113.45"}}\n'
        "\n"
        '{"alert_id": "A-2002", "title": "Multiple failed sign-ins", "entities": {"ip": "198.51.100.7"}}\n',
        encoding="utf-8",
    )
    alerts, bad = readers.read_alerts_jsonl(path)
    assert len(alerts) == 2
    assert bad == []
    assert alerts[1]["ip"] == "198.51.100.7"
