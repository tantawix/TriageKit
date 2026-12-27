"""Failed-login analysis: counts, distinct users, pattern hints and leads.

The output never calls an address malicious. A row is a *lead for review*:
the analyst decides what it means.
"""
from __future__ import annotations

from config import ATTEMPTS_PER_USER_BRUTE, FAILED_LOGIN_THRESHOLD

PATTERN_NONE = "no pattern"
PATTERN_BRUTE = "many attempts, one user"
PATTERN_SPRAY = "few attempts per user, many users"
PATTERN_BRUTE_SHORT = "possible brute force"
PATTERN_SPRAY_SHORT = "possible password spraying"
PATTERN_NONE_SHORT = "no pattern"


def pattern_for(failed, distinct_users, threshold=FAILED_LOGIN_THRESHOLD,
                attempts_per_user=ATTEMPTS_PER_USER_BRUTE):
    """Return (long_label, short_label) describing the shape of the attempts.

    Below the threshold there is no pattern worth naming. At or above it, many
    attempts on one account hints at a brute force; few attempts spread over
    several accounts hints at password spraying.
    """
    if failed < threshold:
        return PATTERN_NONE, PATTERN_NONE_SHORT
    if distinct_users <= 1:
        return PATTERN_BRUTE, PATTERN_BRUTE_SHORT
    if failed / distinct_users >= attempts_per_user:
        return PATTERN_BRUTE, PATTERN_BRUTE_SHORT
    return PATTERN_SPRAY, PATTERN_SPRAY_SHORT


def analyse_attempts(attempts, threshold=FAILED_LOGIN_THRESHOLD,
                     attempts_per_user=ATTEMPTS_PER_USER_BRUTE):
    """Group attempts per source IP.

    `attempts` is a list of dicts with ip, user, failed (bool), order (int) and
    optional source. Every IP that appears in the input gets a row, even when
    it has no failure, so an IP with only a successful login is still visible.
    Rows come back in first-appearance order.
    """
    rows = {}
    for attempt in attempts:
        ip = attempt.get("ip") or ""
        if not ip:
            continue
        row = rows.get(ip)
        if row is None:
            row = {
                "ip": ip,
                "failed": 0,
                "users": set(),
                "success_after": False,
                "first_order": attempt.get("order", 0),
                "first_source": attempt.get("source", ""),
                "first_failure_order": None,
            }
            rows[ip] = row
        if attempt.get("failed"):
            row["failed"] += 1
            row["users"].add(attempt.get("user") or "")
            if row["first_failure_order"] is None:
                row["first_failure_order"] = attempt.get("order", 0)
        else:
            if row["first_failure_order"] is not None and attempt.get("order", 0) > row["first_failure_order"]:
                row["success_after"] = True

    result = []
    for ip, row in sorted(rows.items(), key=lambda item: item[1]["first_order"]):
        long_label, short_label = pattern_for(
            row["failed"], len(row["users"]), threshold, attempts_per_user
        )
        result.append({
            "ip": ip,
            "failed": row["failed"],
            "distinct_users": len(row["users"]),
            "pattern": long_label,
            "pattern_short": short_label,
            "success_after": row["success_after"],
            "lead": row["failed"] >= threshold,
            "first_source": row["first_source"],
        })
    return result


def ssh_attempts(events):
    """Adapt SSH events to the generic attempt list."""
    attempts = []
    for index, event in enumerate(events):
        attempts.append({
            "ip": event.get("ip", ""),
            "user": event.get("user", ""),
            "failed": event.get("event") == "failed",
            "order": index,
            "source": event.get("source", ""),
        })
    return attempts


def signin_attempts(records):
    """Adapt CSV sign-in records to the generic attempt list.

    The result value is compared case-insensitively, because exports mix
    Failure, FAILURE and failure.
    """
    attempts = []
    for index, record in enumerate(records):
        attempts.append({
            "ip": record.get("src_ip", ""),
            "user": record.get("user", ""),
            "failed": record.get("result_normalised") == "failure",
            "order": index,
            "source": record.get("source", ""),
        })
    return attempts


def format_triage_table(rows, include_header=False):
    """Return the four-column per-IP table: ip,failed,distinct_users,pattern.

    The default has no header row, so the output is byte-for-byte comparable
    with the hand-written expected file in expected/expected_triage.txt.
    """
    lines = ["ip,failed,distinct_users,pattern"] if include_header else []
    for row in rows:
        lines.append(
            f"{row['ip']},{row['failed']},{row['distinct_users']},{row['pattern_short']}"
        )
    return "\n".join(lines) + "\n"
