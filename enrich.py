"""Threat-intelligence enrichment: one provider, a cache, pacing and a
bounded retry that respects Retry-After.

Two modes:
  offline - answers come from a local lab intel file, so the whole pipeline
            and the tests run with no internet connection and no key
  live    - HTTPS requests to AbuseIPDB, key read from the environment

Only IP addresses are ever sent. No username, hostname or log line leaves the
machine.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path

from config import (
    API_URL,
    CACHE_TTL_SECONDS,
    DELAY_BETWEEN_REQUESTS_SECONDS,
    ENV_KEY_NAME,
    FALLBACK_WAIT_SECONDS,
    MAX_AGE_IN_DAYS,
    MAX_RETRIES,
    NA,
    OFFLINE_SOURCE_NAME,
    PROVIDER_NAME,
    REQUEST_TIMEOUT_SECONDS,
)
from iocs import is_enrichable

STATUS_OK = "ok"
STATUS_NO_DATA = "no_data"
STATUS_SKIPPED_INTERNAL = "skipped_internal"
STATUS_ERROR_AUTH = "error_auth"
STATUS_ERROR_RATE_LIMITED = "error_rate_limited"
STATUS_ERROR_TIMEOUT = "error_timeout"
STATUS_ERROR_HTTP = "error_http"
STATUS_NOT_ENRICHED = "not_enriched"

# Only a successful answer is worth keeping. An error, a rate limit, a timeout
# or an empty answer is retried on the next run instead of being remembered:
# a stale failure must never hide a later success.
CACHEABLE_STATUSES = (STATUS_OK,)


def mask_key(key):
    """Show only the last four characters of a key, never the whole key."""
    if not key:
        return "(not set)"
    if len(key) <= 4:
        return "****"
    return "****" + key[-4:]


def _result(status, source=NA, score=NA, report_count=NA, country=NA,
            usage_type=NA, checked_at=NA, note=""):
    return {
        "status": status,
        "source": source,
        "score": score,
        "report_count": report_count,
        "country": country,
        "usage_type": usage_type,
        "checked_at_utc": checked_at,
        "note": note,
    }


class Enricher:
    """Looks up one IP at a time, caches answers and never loops forever."""

    def __init__(self, mode="offline", lab_intel_path=None, api_key=None,
                 session=None, delay_seconds=DELAY_BETWEEN_REQUESTS_SECONDS,
                 timeout=REQUEST_TIMEOUT_SECONDS, max_retries=MAX_RETRIES,
                 fallback_wait=FALLBACK_WAIT_SECONDS, sleep=time.sleep,
                 clock=None, cache_path=None, cache_ttl=CACHE_TTL_SECONDS):
        if mode not in ("offline", "live"):
            raise ValueError("mode must be 'offline' or 'live'")
        self.mode = mode
        self.lab_intel_path = Path(lab_intel_path) if lab_intel_path else None
        self.api_key = api_key
        self.session = session
        self.delay_seconds = delay_seconds
        self.timeout = timeout
        self.max_retries = max_retries
        self.fallback_wait = fallback_wait
        self.sleep = sleep
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.cache_path = Path(cache_path) if cache_path else None
        self.cache_ttl = cache_ttl
        self._cache = {}
        self._lab_intel = None
        self._requests = 0
        self.stats = {"cache_hits": 0, "requests": 0, "retries": 0, "lookups": 0}
        if self.cache_path and self.cache_path.exists():
            self._load_cache()

    # -- cache ------------------------------------------------------------
    def _cache_key(self, ip):
        """Cache entries are separated by mode and by address.

        A lab value from the offline file must never be served to a live run,
        and a live value must never be served to an offline run, so the mode is
        part of the key and is stored inside the entry as a second check.
        """
        return f"{self.mode}:{ip}"

    def _load_cache(self):
        try:
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return
        if isinstance(data, dict):
            self._cache = {k: v for k, v in data.items() if isinstance(v, dict)}

    def _save_cache(self):
        if not self.cache_path:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache, indent=2, sort_keys=True), encoding="utf-8")
        except OSError:
            pass  # a cache that cannot be written must not stop a run

    def _cache_is_fresh(self, entry):
        if entry.get("_mode") != self.mode:
            return False
        stamp = entry.get("_cached_at")
        if not stamp:
            return False
        try:
            cached = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return False
        return (self.clock() - cached).total_seconds() < self.cache_ttl

    # -- offline ----------------------------------------------------------
    def _load_lab_intel(self):
        if self._lab_intel is not None:
            return self._lab_intel
        if not self.lab_intel_path or not self.lab_intel_path.exists():
            raise FileNotFoundError(
                f"Offline intel file not found: {self.lab_intel_path} - "
                "pass --lab-intel with a JSON file, or use --live with an API key"
            )
        data = json.loads(self.lab_intel_path.read_text(encoding="utf-8"))
        self._lab_intel = data.get("lookups", data)
        return self._lab_intel

    def _lookup_offline(self, ip):
        try:
            table = self._load_lab_intel()
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            return _result(STATUS_NO_DATA, source=OFFLINE_SOURCE_NAME,
                           checked_at=self._stamp(), note=f"offline intel unavailable: {exc}")
        entry = table.get(ip)
        if not entry:
            return _result(STATUS_NO_DATA, source=OFFLINE_SOURCE_NAME, checked_at=self._stamp(),
                           note="no record in the offline lab intel file (use --live for a real lookup)")
        return _result(
            STATUS_OK,
            source=OFFLINE_SOURCE_NAME,
            score=entry.get("abuseConfidenceScore", NA),
            report_count=entry.get("totalReports", NA),
            country=entry.get("countryCode", NA),
            usage_type=entry.get("usageType", NA),
            checked_at=self._stamp(),
            note="synthetic offline lab value",
        )

    # -- live -------------------------------------------------------------
    def _stamp(self):
        return self.clock().strftime("%Y-%m-%dT%H:%M:%SZ")

    def _pace(self):
        if self._requests:
            self.sleep(self.delay_seconds)
        self._requests += 1
        self.stats["requests"] += 1

    def _get_session(self):
        if self.session is not None:
            return self.session
        import requests  # imported only when a live lookup is actually made
        self.session = requests.Session()
        return self.session

    def _lookup_live(self, ip):
        session = self._get_session()
        headers = {"Key": self.api_key or "", "Accept": "application/json"}
        params = {"ipAddress": ip, "maxAgeInDays": MAX_AGE_IN_DAYS}
        attempt = 0
        last_note = ""
        while True:
            self._pace()
            try:
                response = session.get(API_URL, headers=headers, params=params, timeout=self.timeout)
            except Exception as exc:  # requests.RequestException and fake-session errors
                last_note = f"request failed: {type(exc).__name__}"
                if attempt < self.max_retries:
                    attempt += 1
                    self.stats["retries"] += 1
                    self.sleep(self.fallback_wait)
                    continue
                return _result(STATUS_ERROR_TIMEOUT, source=PROVIDER_NAME,
                               checked_at=self._stamp(),
                               note=f"{last_note} after {attempt} retries")

            status_code = getattr(response, "status_code", 0)
            if status_code == 200:
                try:
                    payload = response.json().get("data", {})
                except Exception:
                    return _result(STATUS_ERROR_HTTP, source=PROVIDER_NAME,
                                   checked_at=self._stamp(),
                                   note="HTTP 200 but the body was not valid JSON")
                return _result(
                    STATUS_OK,
                    source=PROVIDER_NAME,
                    score=payload.get("abuseConfidenceScore", NA),
                    report_count=payload.get("totalReports", NA),
                    country=payload.get("countryCode", NA),
                    usage_type=payload.get("usageType", NA),
                    checked_at=self._stamp(),
                    note="one provider's opinion, not a verdict",
                )
            if status_code in (401, 403):
                return _result(STATUS_ERROR_AUTH, source=PROVIDER_NAME,
                               checked_at=self._stamp(),
                               note=f"HTTP {status_code}: the API key was rejected - "
                                    f"check {ENV_KEY_NAME}; not retried")
            if status_code == 429:
                if attempt >= self.max_retries:
                    return _result(STATUS_ERROR_RATE_LIMITED, source=PROVIDER_NAME,
                                   checked_at=self._stamp(),
                                   note=f"HTTP 429: still rate limited after {attempt} retries")
                wait = _retry_after_seconds(response) or self.fallback_wait
                attempt += 1
                self.stats["retries"] += 1
                last_note = f"HTTP 429: waited {wait}s and retried"
                self.sleep(wait)
                continue
            if 500 <= status_code < 600 and attempt < self.max_retries:
                attempt += 1
                self.stats["retries"] += 1
                self.sleep(self.fallback_wait)
                continue
            return _result(STATUS_ERROR_HTTP, source=PROVIDER_NAME,
                           checked_at=self._stamp(),
                           note=f"HTTP {status_code}: unexpected answer from the provider")

    # -- public -----------------------------------------------------------
    def lookup(self, ip):
        """Return one enrichment result dict for `ip`."""
        self.stats["lookups"] += 1
        if not is_enrichable(ip):
            return _result(STATUS_SKIPPED_INTERNAL, checked_at=NA,
                           note="internal or reserved address: never sent to a provider")

        key = self._cache_key(ip)
        cached = self._cache.get(key)
        if cached and self._cache_is_fresh(cached):
            self.stats["cache_hits"] += 1
            result = {k: v for k, v in cached.items() if not k.startswith("_")}
            # The note is left exactly as it was first written so a second run
            # produces the same report. Cache use is counted in stats and in
            # the audit log instead.
            result["cached"] = True
            return result

        result = self._lookup_offline(ip) if self.mode == "offline" else self._lookup_live(ip)
        if result.get("status") in CACHEABLE_STATUSES:
            entry = dict(result)
            entry["_cached_at"] = self._stamp()
            entry["_mode"] = self.mode
            self._cache[key] = entry
            self._save_cache()
        else:
            # An error, a rate limit, a timeout or an empty answer is not kept:
            # the next run asks again instead of replaying a failure.
            self.stats["not_cached"] = self.stats.get("not_cached", 0) + 1
        return result


def _retry_after_seconds(response):
    """Read the Retry-After header as a number of seconds, if it is usable."""
    headers = getattr(response, "headers", {}) or {}
    raw = None
    for key, value in headers.items():
        if str(key).lower() == "retry-after":
            raw = value
            break
    if raw is None:
        return None
    try:
        seconds = int(str(raw).strip())
    except (TypeError, ValueError):
        return None
    if seconds < 0:
        return None
    return min(seconds, 120)  # never sleep longer than two minutes per retry
