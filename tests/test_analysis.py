"""Failed-login analysis: threshold edges, pattern hints, success-after."""
import analysis


def build(rows):
    return [
        {"ip": ip, "user": user, "failed": failed, "order": index, "source": "test"}
        for index, (ip, user, failed) in enumerate(rows)
    ]


def test_threshold_at_below_and_many_users():
    rows = analysis.analyse_attempts(build([
        ("203.0.113.10", "alice", True),
        ("203.0.113.10", "bob", True),
        ("203.0.113.10", "carol", True),      # exactly at the threshold of 3
        ("198.51.100.5", "dave", True),
        ("198.51.100.5", "dave", True),       # one below the threshold
        ("192.0.2.99", "root", True),
        ("192.0.2.99", "root", True),
        ("192.0.2.99", "root", True),
        ("192.0.2.99", "root", True),         # many attempts, one user
    ]))
    by_ip = {row["ip"]: row for row in rows}
    assert by_ip["203.0.113.10"]["failed"] == 3
    assert by_ip["203.0.113.10"]["lead"] is True
    assert by_ip["198.51.100.5"]["failed"] == 2
    assert by_ip["198.51.100.5"]["lead"] is False
    assert by_ip["192.0.2.99"]["distinct_users"] == 1


def test_pattern_labels_brute_force_and_spraying():
    rows = analysis.analyse_attempts(build([
        ("203.0.113.10", "alice", True),
        ("203.0.113.10", "bob", True),
        ("203.0.113.10", "carol", True),
        ("192.0.2.99", "root", True),
        ("192.0.2.99", "root", True),
        ("192.0.2.99", "root", True),
        ("192.0.2.99", "root", True),
    ]))
    by_ip = {row["ip"]: row for row in rows}
    assert by_ip["203.0.113.10"]["pattern"] == analysis.PATTERN_SPRAY
    assert by_ip["192.0.2.99"]["pattern"] == analysis.PATTERN_BRUTE


def test_success_after_is_only_true_when_it_follows_a_failure():
    rows = analysis.analyse_attempts(build([
        ("198.51.100.7", "deploy", True),
        ("198.51.100.7", "deploy", False),     # accepted after the failure
        ("192.0.2.44", "analyst", False),      # success with no failure before it
    ]))
    by_ip = {row["ip"]: row for row in rows}
    assert by_ip["198.51.100.7"]["success_after"] is True
    assert by_ip["192.0.2.44"]["success_after"] is False


def test_output_wording_never_calls_an_address_malicious():
    rows = analysis.analyse_attempts(build([
        ("203.0.113.10", "alice", True),
        ("203.0.113.10", "bob", True),
        ("203.0.113.10", "carol", True),
    ]))
    table = analysis.format_triage_table(rows).lower()
    assert "malicious" not in table
    assert "blocked" not in table
    assert "possible password spraying" in table


def test_triage_table_matches_the_documented_column_order():
    rows = analysis.analyse_attempts(build([("203.0.113.9", "kim", False)]))
    assert analysis.format_triage_table(rows) == "203.0.113.9,0,0,no pattern\n"
    assert analysis.format_triage_table(rows, include_header=True).splitlines()[0] == \
        "ip,failed,distinct_users,pattern"
