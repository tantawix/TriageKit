"""Recommendations: the only place where a high-impact action is mentioned.

TriageKit never blocks, disables, isolates or deletes anything. It writes
lines that an analyst can approve, change or reject.
"""
from __future__ import annotations

from config import ALLOWLIST, FAILED_LOGIN_THRESHOLD, SCORE_REVIEW_THRESHOLD
from iocs import defang, is_enrichable

def header_text(allowlist=ALLOWLIST):
    """Fixed header plus the allowlist in force, so the decision is visible."""
    allowed = ", ".join(sorted(allowlist))
    return (
        "# TriageKit recommendations\n"
        "# Every line below is a RECOMMENDATION. No action has been taken.\n"
        "# TriageKit has no function that blocks, disables, isolates or deletes anything.\n"
        "# An analyst decides, and the change is made in the tool that owns the control.\n"
        f"# allowlist in force (never recommended for blocking): {allowed}\n"
    )


def build_recommendations(rows, allowlist=ALLOWLIST, threshold=FAILED_LOGIN_THRESHOLD,
                          score_threshold=SCORE_REVIEW_THRESHOLD):
    """Turn report rows into recommendation lines.

    `rows` are report rows carrying ioc_raw, ssh_failed_logins,
    signin_failed_logins and score. Allowlisted addresses are shown as skipped
    so the decision is visible instead of silent.
    """
    lines = [header_text(allowlist).rstrip("\n"), ""]
    counted = 0
    for row in rows:
        raw = row.get("ioc_raw") or ""
        if not raw:
            continue
        shown = defang(raw)
        ssh_failed = _as_int(row.get("ssh_failed_logins"))
        signin_failed = _as_int(row.get("signin_failed_logins"))
        score = _as_int(row.get("score"))
        flagged = max(ssh_failed, signin_failed) >= threshold

        if raw in allowlist:
            if flagged:
                lines.append(
                    f"# skipped {shown}: on the allowlist, so no blocking recommendation is made"
                )
            continue
        if flagged:
            counted += 1
            where = []
            if ssh_failed:
                where.append(f"{ssh_failed} failed SSH logins")
            if signin_failed:
                where.append(f"{signin_failed} failed sign-ins")
            detail = " and ".join(where) if where else "attempts at or above the threshold"
            if is_enrichable(raw):
                lines.append(
                    f"RECOMMEND block {shown}: needs analyst approval - {detail}, "
                    f"at or above the threshold of {threshold}"
                )
            else:
                lines.append(
                    f"RECOMMEND escalate {shown} to the network team: needs analyst approval - "
                    f"{detail}; this is an internal address, so it is escalated, not blocked"
                )
            continue
        if score is not None and score >= score_threshold:
            counted += 1
            lines.append(
                f"RECOMMEND review {shown}: needs analyst approval - reputation score {score} "
                f"from {row.get('source', 'the provider')} at {row.get('checked_at_utc', 'N/A')}; "
                "a score is one source's opinion, not proof"
            )
    if counted == 0:
        lines.append("# No item reached the recommendation threshold in this run.")
    return "\n".join(lines) + "\n"


def write_recommendations(path, text):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return text.count("RECOMMEND ")


def _as_int(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return 0
