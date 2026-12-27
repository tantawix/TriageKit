"""Recommendations: allowlist, approval wording, and no action ever taken."""
import recommendations
from config import ALLOWLIST


def row(**overrides):
    base = {
        "ioc": "203[.]0[.]113[.]45",
        "ioc_raw": "203.0.113.45",
        "ssh_failed_logins": 6,
        "signin_failed_logins": 0,
        "score": 85,
        "source": "lab_intel_file",
        "checked_at_utc": "2026-03-12T12:00:00Z",
    }
    base.update(overrides)
    return base


def test_flagged_address_becomes_a_recommendation_that_needs_approval():
    text = recommendations.build_recommendations([row()])
    assert "RECOMMEND block 203[.]0[.]113[.]45: needs analyst approval" in text
    assert "no action has been taken" in text.lower()


def test_allowlisted_address_is_skipped_visibly():
    text = recommendations.build_recommendations([
        row(ioc="192[.]0[.]2[.]10", ioc_raw="192.0.2.10", ssh_failed_logins=9)])
    assert "RECOMMEND block 192[.]0[.]2[.]10" not in text
    assert "# skipped 192[.]0[.]2[.]10: on the allowlist" in text
    assert "192.0.2.10" in ALLOWLIST


def test_internal_address_is_escalated_instead_of_blocked():
    text = recommendations.build_recommendations([
        row(ioc="10[.]0[.]0[.]53", ioc_raw="10.0.0.53", ssh_failed_logins=5)])
    assert "RECOMMEND escalate 10[.]0[.]0[.]53" in text
    assert "RECOMMEND block 10[.]0[.]0[.]53" not in text


def test_high_score_without_a_login_lead_gets_a_review_line():
    text = recommendations.build_recommendations([
        row(ioc="203[.]0[.]113[.]99", ioc_raw="203.0.113.99", ssh_failed_logins=0, score=60)])
    assert "RECOMMEND review 203[.]0[.]113[.]99" in text
    assert "not proof" in text


def test_quiet_run_says_so_instead_of_inventing_work():
    text = recommendations.build_recommendations([row(ssh_failed_logins=0, score=0)])
    assert "No item reached the recommendation threshold" in text
    assert "RECOMMEND " not in text
