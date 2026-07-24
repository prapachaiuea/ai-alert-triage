from pathlib import Path

from triage.ioc_extract import extract_iocs, is_private_or_reserved_ip

SAMPLES = Path(__file__).resolve().parent.parent / "data" / "samples"


def _ioc_values(text: str, ioc_type: str) -> set:
    return {ioc.value for ioc in extract_iocs(text) if ioc.type == ioc_type}


def test_extracts_ip_from_outbound_connection_sample():
    text = (SAMPLES / "01_suspicious_outbound_connection.json").read_text(encoding="utf-8")
    assert "203.0.113.55" in _ioc_values(text, "ip")


def test_extracts_sha256_from_malware_sample():
    text = (SAMPLES / "02_malware_hash_detection.json").read_text(encoding="utf-8")
    hashes = _ioc_values(text, "sha256")
    assert "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" in hashes


def test_extracts_ip_from_brute_force_sample():
    text = (SAMPLES / "03_brute_force_login.json").read_text(encoding="utf-8")
    assert "198.51.100.23" in _ioc_values(text, "ip")


def test_extracts_domain_from_dns_beacon_sample():
    text = (SAMPLES / "04_dns_beacon.json").read_text(encoding="utf-8")
    domains = _ioc_values(text, "domain")
    assert "a1b2c3d4e5f6.dyn-updates.example" in domains


def test_extracts_defanged_domain():
    iocs = extract_iocs("Beacon observed to evil[.]example[.]com over HTTPS.")
    domains = {ioc.value for ioc in iocs if ioc.type == "domain"}
    assert any("evil" in d and "example.com" in d for d in domains)
    assert all(ioc.was_defanged for ioc in iocs if "evil" in ioc.value)


def test_dedupes_repeated_indicators():
    iocs = extract_iocs("10.0.0.5 connected. Later, 10.0.0.5 connected again.")
    ip_matches = [ioc for ioc in iocs if ioc.value == "10.0.0.5"]
    assert len(ip_matches) == 1


def test_domain_not_duplicated_when_part_of_url():
    iocs = extract_iocs("Fetch payload from http://bad-domain.example/payload.exe now.")
    domain_values = {ioc.value for ioc in iocs if ioc.type == "domain"}
    assert "bad-domain.example" not in domain_values
    url_values = {ioc.value for ioc in iocs if ioc.type == "url"}
    assert any("bad-domain.example" in u for u in url_values)


def test_does_not_misclassify_filenames_as_domains():
    iocs = extract_iocs('{"process": "powershell.exe", "file": "update.exe", "user": "j.suwan"}')
    domain_values = {ioc.value for ioc in iocs if ioc.type == "domain"}
    assert domain_values == set()


def test_still_extracts_real_short_domain():
    iocs = extract_iocs("Beaconing to a1.example-c2.net observed.")
    domain_values = {ioc.value for ioc in iocs if ioc.type == "domain"}
    assert "a1.example-c2.net" in domain_values


def test_is_private_or_reserved_ip():
    assert is_private_or_reserved_ip("10.0.4.22") is True
    assert is_private_or_reserved_ip("192.168.1.1") is True
    assert is_private_or_reserved_ip("127.0.0.1") is True
    # RFC 5737 TEST-NET ranges (used by the sample alerts) are correctly
    # treated as non-routable by Python's ipaddress module - enrichment
    # should skip these too, same as private ranges.
    assert is_private_or_reserved_ip("203.0.113.55") is True
    assert is_private_or_reserved_ip("8.8.8.8") is False
    assert is_private_or_reserved_ip("not-an-ip") is False
