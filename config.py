"""Central configuration for TriageKit.

Every tunable value lives here so the threshold, the allowlist, the retry limit
and the pacing delay are defined in exactly one place (maintainability
requirement). Nothing in this file is secret: the API key is read from an
environment variable at run time (see ENV_KEY_NAME).
"""

# --- Failed-login analysis -------------------------------------------------
# An IP whose failed-login count reaches this number is reported as a *lead*
# for analyst review. It is never reported as a verdict.
FAILED_LOGIN_THRESHOLD = 3

# Attempts per username at or above this number hints at a brute force;
# below it, with several usernames, it hints at password spraying.
ATTEMPTS_PER_USER_BRUTE = 3

# --- Allowlist -------------------------------------------------------------
# Addresses that are never recommended for blocking: loopback and the lab's
# own infrastructure (analyst workstation, proxy).
ALLOWLIST = frozenset({"127.0.0.1", "192.0.2.10", "10.0.0.15"})

# --- Enrichment ------------------------------------------------------------
ENV_KEY_NAME = "ABUSEIPDB_API_KEY"
PROVIDER_NAME = "AbuseIPDB"
OFFLINE_SOURCE_NAME = "lab_intel_file"
API_URL = "https://api.abuseipdb.com/api/v2/check"
MAX_AGE_IN_DAYS = 90
REQUEST_TIMEOUT_SECONDS = 10
DELAY_BETWEEN_REQUESTS_SECONDS = 1.5   # pacing between live requests
MAX_RETRIES = 3                        # bounded retry for 429 / timeouts
FALLBACK_WAIT_SECONDS = 5              # used when 429 has no Retry-After
CACHE_FILE_NAME = "enrichment_cache.json"
CACHE_TTL_SECONDS = 24 * 60 * 60
SCORE_REVIEW_THRESHOLD = 50            # a score at or above this is worth a look

# --- IOC extraction --------------------------------------------------------
# File extensions that make a domain-shaped string a file name, not a domain.
# Documented here and in README.md ("Ignored file extensions").
IGNORED_DOMAIN_EXTENSIONS = frozenset({
    "exe", "dll", "sys", "scr", "msi", "bat", "cmd", "ps1", "vbs", "js", "jar",
    "pdf", "doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "txt", "log",
    "csv", "json", "jsonl", "xml", "yml", "yaml", "ini", "conf", "cfg", "bak",
    "tmp", "zip", "gz", "tgz", "7z", "rar", "iso", "img", "bin", "dat",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico", "mp4", "mov", "mp3",
    "py", "pyc", "sh", "psm1", "md", "html", "htm", "css", "php", "asp",
})

# Address blocks reserved for documentation (RFC 5737). The lab uses these as
# its "public" addresses, so they are the one exception to the public-address
# check: see iocs.is_enrichable() and README.md ("Which addresses are sent").
DOCUMENTATION_RANGES = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")

# --- Output ----------------------------------------------------------------
NA = "N/A"
REPORT_FILE_NAME = "report.csv"
AUDIT_FILE_NAME = "audit_log.txt"
RECOMMENDATIONS_FILE_NAME = "recommendations.txt"
TRIAGE_FILE_NAME = "triage.csv"
