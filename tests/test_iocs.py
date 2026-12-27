"""IOC extraction: duplicates, invalid addresses, hash length, defanging, file names."""
from pathlib import Path

import iocs

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA = REPO_ROOT / "data"
EXPECTED = REPO_ROOT / "expected"


def test_duplicates_removed_and_order_is_predictable():
    found = iocs.extract_iocs("203.0.113.45 then 198.51.100.7 then 203.0.113.45 again")
    assert found["ip"] == ["203.0.113.45", "198.51.100.7"]


def test_invalid_address_is_rejected_not_extracted():
    found = iocs.extract_iocs("build 999.10.10.10 started")
    assert found["ip"] == []
    assert ("999.10.10.10", "not a valid IPv4 address") in found["rejected"]


def test_sha256_is_not_cut_into_a_md5_or_sha1():
    digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    found = iocs.extract_iocs(f"sha256={digest}")
    assert found["sha256"] == [digest]
    assert found["md5"] == []
    assert found["sha1"] == []


def test_defanged_ip_and_url_are_refanged():
    found = iocs.extract_iocs("note 203[.]0[.]113[.]99 and hxxp://login-check[.]example[.]com/verify")
    assert "203.0.113.99" in found["ip"]
    assert "login-check.example.com" in found["domain"]


def test_file_name_that_looks_like_a_domain_is_filtered():
    found = iocs.extract_iocs("powershell.exe invoice.pdf host=cdn-files.example.net")
    assert found["domain"] == ["cdn-files.example.net"]
    reasons = dict(found["rejected"])
    assert reasons["powershell.exe"] == "file name, not a domain"
    assert reasons["invoice.pdf"] == "file name, not a domain"


def test_empty_input_returns_empty_lists():
    found = iocs.extract_iocs("")
    assert found["ip"] == [] and found["domain"] == [] and found["md5"] == []
    assert found["sha1"] == [] and found["sha256"] == [] and found["rejected"] == []


def test_whole_mixed_log_file_matches_the_hand_written_expected_file():
    text = (DATA / "mixed_log.txt").read_text(encoding="utf-8")
    produced = iocs.format_ioc_report(iocs.extract_iocs(text))
    expected = (EXPECTED / "expected_iocs_mixed_log.txt").read_text(encoding="utf-8")
    assert produced == expected


def test_whole_auth_sample_file_matches_the_hand_written_expected_ips():
    text = (DATA / "samples" / "auth_sample.log").read_text(encoding="utf-8")
    produced = "\n".join(iocs.extract_iocs(text)["ip"]) + "\n"
    expected = (EXPECTED / "expected_ips.txt").read_text(encoding="utf-8")
    assert produced == expected


def test_only_documentation_ranges_and_public_addresses_are_enrichable():
    assert iocs.is_enrichable("203.0.113.45") is True     # lab "public" block
    assert iocs.is_enrichable("10.0.0.15") is False       # private
    assert iocs.is_enrichable("127.0.0.1") is False       # loopback
    assert iocs.is_enrichable("169.254.10.10") is False   # link-local
