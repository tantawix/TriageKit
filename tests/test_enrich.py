"""Enrichment: offline mode, cache, 401, 429 with and without Retry-After."""
import pytest

from enrich import (
    STATUS_ERROR_AUTH,
    STATUS_ERROR_RATE_LIMITED,
    STATUS_OK,
    STATUS_SKIPPED_INTERNAL,
    Enricher,
    mask_key,
)


class FakeResponse:
    def __init__(self, status_code, payload=None, headers=None):
        self.status_code = status_code
        self._payload = payload or {}
        self.headers = headers or {}

    def json(self):
        return self._payload


class FakeSession:
    """Records every request and replays a scripted list of responses."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, headers=None, params=None, timeout=None):
        self.calls.append({"url": url, "headers": headers, "params": params, "timeout": timeout})
        if not self.responses:
            raise AssertionError("the enricher made an extra request it should not make")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def make_enricher(session, sleeps=None, **kwargs):
    sleeps = sleeps if sleeps is not None else []
    options = dict(mode="live", api_key="test-key-1234", session=session,
                   delay_seconds=0, timeout=1, max_retries=2, fallback_wait=5,
                   sleep=sleeps.append)
    options.update(kwargs)
    return Enricher(**options)


def test_successful_live_response_keeps_only_the_fields_we_need():
    session = FakeSession([FakeResponse(200, {"data": {
        "abuseConfidenceScore": 85, "totalReports": 42,
        "countryCode": "ZZ", "usageType": "Data Center",
        "isp": "should not be kept", "domain": "should not be kept",
    }})])
    result = make_enricher(session).lookup("203.0.113.45")
    assert result["status"] == STATUS_OK
    assert result["score"] == 85
    assert result["report_count"] == 42
    assert result["source"] == "AbuseIPDB"
    assert result["checked_at_utc"].endswith("Z")
    assert "isp" not in result and "domain" not in result
    assert session.calls[0]["params"]["ipAddress"] == "203.0.113.45"


def test_cache_avoids_a_repeated_lookup():
    session = FakeSession([FakeResponse(200, {"data": {"abuseConfidenceScore": 10}})])
    enricher = make_enricher(session)
    first = enricher.lookup("203.0.113.45")
    second = enricher.lookup("203.0.113.45")
    assert len(session.calls) == 1
    assert enricher.stats["cache_hits"] == 1
    assert first["status"] == STATUS_OK and second["status"] == STATUS_OK
    assert second.get("cached") is True
    assert second["note"] == first["note"]      # the report stays reproducible


def test_401_is_reported_clearly_and_not_retried():
    session = FakeSession([FakeResponse(401)])
    result = make_enricher(session).lookup("203.0.113.45")
    assert result["status"] == STATUS_ERROR_AUTH
    assert "ABUSEIPDB_API_KEY" in result["note"]
    assert len(session.calls) == 1


def test_429_waits_for_the_retry_after_value_then_succeeds():
    session = FakeSession([
        FakeResponse(429, headers={"Retry-After": "2"}),
        FakeResponse(200, {"data": {"abuseConfidenceScore": 55}}),
    ])
    sleeps = []
    result = make_enricher(session, sleeps=sleeps).lookup("203.0.113.45")
    assert result["status"] == STATUS_OK
    assert [wait for wait in sleeps if wait] == [2]   # pacing sleeps are 0 in tests
    assert len(session.calls) == 2


def test_429_without_retry_after_uses_the_fallback_and_gives_up():
    session = FakeSession([FakeResponse(429), FakeResponse(429), FakeResponse(429)])
    sleeps = []
    result = make_enricher(session, sleeps=sleeps).lookup("203.0.113.45")
    assert result["status"] == STATUS_ERROR_RATE_LIMITED
    assert [wait for wait in sleeps if wait] == [5, 5]   # bounded: two retries, then a record
    assert len(session.calls) == 3          # one try plus two retries, never endless


def test_internal_address_is_never_sent_to_the_provider():
    session = FakeSession([])
    result = make_enricher(session).lookup("10.0.0.15")
    assert result["status"] == STATUS_SKIPPED_INTERNAL
    assert session.calls == []


def test_offline_mode_reads_the_lab_intel_file(tmp_path):
    intel = tmp_path / "lab_intel.json"
    intel.write_text('{"lookups": {"203.0.113.45": {"abuseConfidenceScore": 85, "totalReports": 42}}}',
                     encoding="utf-8")
    enricher = Enricher(mode="offline", lab_intel_path=intel, sleep=lambda _s: None)
    result = enricher.lookup("203.0.113.45")
    assert result["status"] == STATUS_OK
    assert result["source"] == "lab_intel_file"
    assert result["score"] == 85
    missing = enricher.lookup("192.0.2.44")
    assert missing["status"] == "no_data"


def test_mask_key_shows_only_the_last_four_characters():
    assert mask_key("abcdef123456") == "****3456"
    assert mask_key("") == "(not set)"
    assert mask_key(None) == "(not set)"
