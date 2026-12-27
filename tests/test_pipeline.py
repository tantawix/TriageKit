"""End-to-end tests: the whole run, the expected files, the exit codes."""
import re
import time
from pathlib import Path

import analysis
import readers
import report
import triagekit

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data"
EXPECTED = REPO_ROOT / "expected"

UTC_LINE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z [a-z_]+ ")


def run_pipeline(tmp_path, capsys, *extra):
    code = triagekit.main([
        "run",
        "--input", str(DATA),
        "--outdir", str(tmp_path),
        "--offline",
        "--lab-intel", str(DATA / "lab_intel.json"),
        "--frozen-time", "2026-03-12T12:00:00Z",
        *extra,
    ])
    capsys.readouterr()
    return code


def test_full_run_matches_the_hand_written_expected_report(tmp_path, capsys):
    assert run_pipeline(tmp_path, capsys) == 0
    produced = (tmp_path / "report.csv").read_text(encoding="utf-8")
    expected = (EXPECTED / "expected_report.csv").read_text(encoding="utf-8")
    assert produced == expected


def test_full_run_recommendations_match_the_expected_file(tmp_path, capsys):
    assert run_pipeline(tmp_path, capsys) == 0
    produced = (tmp_path / "recommendations.txt").read_text(encoding="utf-8")
    expected = (EXPECTED / "expected_recommendations.txt").read_text(encoding="utf-8")
    assert produced == expected


def test_report_has_one_row_per_unique_ioc(tmp_path, capsys):
    assert run_pipeline(tmp_path, capsys) == 0
    rows = report.read_report(tmp_path / "report.csv")
    iocs_written = [row["ioc"] for row in rows]
    assert len(iocs_written) == len(set(iocs_written)) == 12


def test_every_row_has_a_status_and_no_row_is_dropped(tmp_path, capsys):
    assert run_pipeline(tmp_path, capsys) == 0
    rows = report.read_report(tmp_path / "report.csv")
    assert all(row["status"] for row in rows)
    statuses = {row["status"] for row in rows}
    assert {"ok", "no_data", "skipped_internal", "not_enriched"} <= statuses


def test_live_run_without_the_key_stops_with_a_clear_message(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    code = triagekit.main(["run", "--input", str(DATA), "--outdir", str(tmp_path), "--live"])
    captured = capsys.readouterr()
    assert code == triagekit.EXIT_USAGE
    assert "ABUSEIPDB_API_KEY" in captured.err
    assert not (tmp_path / "report.csv").exists()


def test_missing_input_file_stops_with_a_clear_message(tmp_path, capsys):
    code = triagekit.main(["run", "--input", str(tmp_path / "nothing-here"),
                           "--outdir", str(tmp_path), "--offline"])
    captured = capsys.readouterr()
    assert code == triagekit.EXIT_RUN_ERROR
    assert "not found" in captured.err


def test_audit_log_writes_a_utc_timestamp_on_every_line(tmp_path, capsys):
    assert run_pipeline(tmp_path, capsys) == 0
    lines = (tmp_path / "audit_log.txt").read_text(encoding="utf-8").splitlines()
    assert lines
    for line in lines:
        assert UTC_LINE.match(line), line
    assert any("enrichment_lookup" in line for line in lines)
    assert any("report_written" in line for line in lines)


def test_results_command_keeps_bad_records_and_neutralises_a_formula(tmp_path, capsys):
    target = tmp_path / "report_from_results.csv"
    code = triagekit.main(["results", "--input", str(DATA / "results.json"),
                           "--report", str(target)])
    capsys.readouterr()
    assert code == 0
    rows = report.read_report(target)
    assert len(rows) == 4                       # four records in, four rows out
    iocs_written = [row["ioc"] for row in rows]
    assert "'=SUM(1+2)" in iocs_written         # formula neutralised
    unknown = [row for row in rows if row["status"] == "incomplete"]
    assert len(unknown) == 2                    # "unknown" score and the missing score
    assert all(row["status"] for row in rows)


def test_no_module_can_take_a_high_impact_action():
    forbidden = ("subprocess", "os.system", "shutil.rmtree", "iptables", "netsh")
    for path in REPO_ROOT.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        for word in forbidden:
            assert word not in text, f"{word} found in {path.name}"
        for name in ("def block_", "def isolate_", "def disable_", "def delete_"):
            assert name not in text, f"{name} found in {path.name}"


def test_only_the_enrichment_module_talks_to_the_network():
    for path in REPO_ROOT.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        if path.name == "enrich.py":
            continue
        assert "import requests" not in text, f"network client imported in {path.name}"


def test_ten_thousand_line_log_is_read_and_counted_in_a_few_seconds(tmp_path):
    lines = (DATA / "auth.log").read_text(encoding="utf-8").splitlines()
    big = tmp_path / "big.log"
    big.write_text("\n".join(lines * 1000) + "\n", encoding="utf-8")
    started = time.perf_counter()
    events = readers.read_ssh_log(big)
    rows = analysis.analyse_attempts(analysis.ssh_attempts(events))
    elapsed = time.perf_counter() - started
    assert len(events) == 10000
    assert elapsed < 5.0, f"took {elapsed:.2f}s for 10,000 lines"


def test_gitignore_protects_secret_files():
    text = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for entry in (".env", "*.key", "enrichment_cache.json"):
        assert entry in text
