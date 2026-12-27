"""IOC extraction from free text.

A regular expression finds the *shape* of a candidate; validation decides
whether the candidate is usable. IPs are validated with the ipaddress module,
hashes by length and hex characters, domains by their last label. Defanged
input is refanged inside this module only: the report writes IOCs defanged
again.
"""
from __future__ import annotations

import ipaddress
import re

from config import DOCUMENTATION_RANGES, IGNORED_DOMAIN_EXTENSIONS

# --- Refanging -------------------------------------------------------------
# Ordered: longer forms first so hxxps is not turned into http + s.
REFANG_RULES = (
    (re.compile(r"hxxps", re.IGNORECASE), "https"),
    (re.compile(r"hxxp", re.IGNORECASE), "http"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", re.IGNORECASE), "."),
)

IP_CANDIDATE_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN_CANDIDATE_RE = re.compile(
    r"(?<![@\w.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w.-])"
)
SHA256_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
SHA1_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])")
MD5_RE = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])")

DOC_RANGES = tuple(ipaddress.ip_network(cidr) for cidr in DOCUMENTATION_RANGES)


def refang(text):
    """Turn defanged indicators back into their real form (in memory only)."""
    if not text:
        return ""
    result = text
    for pattern, replacement in REFANG_RULES:
        result = pattern.sub(replacement, result)
    return result


def defang(value):
    """Write an indicator in a form that cannot be clicked by accident."""
    if not value:
        return value
    return str(value).replace(".", "[.]")


def is_valid_ipv4(candidate):
    """True only for a dotted-quad that ipaddress accepts as IPv4."""
    try:
        return isinstance(ipaddress.ip_address(candidate), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_documentation_address(address):
    ip = ipaddress.ip_address(address)
    return any(ip in network for network in DOC_RANGES)


def is_enrichable(address):
    """Decide whether an address may be sent to a threat-intelligence provider.

    Only addresses that are routable on the public internet are sent. The lab
    uses the RFC 5737 documentation blocks as its "public" addresses, so those
    three blocks are the one documented exception; every other reserved,
    private, loopback or link-local address stays local.
    """
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if is_documentation_address(address):
        return True
    if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or ip.is_unspecified):
        return False
    return True


def _overlaps(span, taken):
    start, end = span
    return any(start < other_end and other_start < end for other_start, other_end in taken)


def _hex_values(text, pattern, taken):
    """Return (values, spans) for hex matches that do not overlap `taken`."""
    values, spans = [], []
    for match in pattern.finditer(text):
        span = (match.start(), match.end())
        if _overlaps(span, taken):
            continue
        values.append(match.group(0).lower())
        spans.append(span)
    return values, spans


def _unique_in_order(values):
    seen, ordered = set(), []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return ordered


def extract_iocs(text):
    """Extract IPs, domains, MD5, SHA-1 and SHA-256 from free text.

    Returns a dict with one list per type plus `rejected`, a list of
    (candidate, reason) pairs so a reader can see what was thrown away.
    """
    real = refang(text or "")
    rejected = []

    # --- IPv4 candidates ---
    ips = []
    for match in IP_CANDIDATE_RE.finditer(real):
        candidate = match.group(0)
        if is_valid_ipv4(candidate):
            ips.append(candidate)
        else:
            rejected.append((match.start(), candidate, "not a valid IPv4 address"))

    # --- Hashes: longest first so a SHA-256 is never cut into an MD5 ---
    taken = []
    sha256, spans = _hex_values(real, SHA256_RE, taken)
    taken.extend(spans)
    sha1, spans = _hex_values(real, SHA1_RE, taken)
    taken.extend(spans)
    md5, spans = _hex_values(real, MD5_RE, taken)
    taken.extend(spans)

    # --- Domains ---
    domains = []
    for match in DOMAIN_CANDIDATE_RE.finditer(real):
        candidate = match.group(0)
        last_label = candidate.rsplit(".", 1)[-1].lower()
        if last_label in IGNORED_DOMAIN_EXTENSIONS:
            rejected.append((match.start(), candidate, "file name, not a domain"))
            continue
        if is_valid_ipv4(candidate):
            continue
        domains.append(candidate.lower())

    rejected.sort(key=lambda item: item[0])
    return {
        "ip": _unique_in_order(ips),
        "domain": _unique_in_order(sorted(domains)),
        "md5": _unique_in_order(md5),
        "sha1": _unique_in_order(sha1),
        "sha256": _unique_in_order(sha256),
        "rejected": [(candidate, reason) for _pos, candidate, reason in rejected],
    }


def format_ioc_report(extraction):
    """Render an extraction as the sectioned text used in expected/ files."""
    sections = [
        ("IPs (first appearance):", extraction["ip"]),
        ("Domains (sorted):", extraction["domain"]),
        ("MD5:", extraction["md5"]),
        ("SHA-1:", extraction["sha1"]),
        ("SHA-256:", extraction["sha256"]),
    ]
    lines = []
    for title, values in sections:
        lines.append(title)
        if values:
            lines.extend(values)
        else:
            lines.append("(none)")
    lines.append("Rejected candidates:")
    if extraction["rejected"]:
        for candidate, reason in extraction["rejected"]:
            lines.append(f"{candidate} {reason}")
    else:
        lines.append("(none)")
    return "\n".join(lines) + "\n"
