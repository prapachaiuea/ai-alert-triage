import httpx
import pytest

from triage.enrichment.abuseipdb import AbuseIPDBClient
from triage.enrichment.cache import DiskCache
from triage.enrichment.virustotal import VirusTotalClient
from triage.models import IOC


class FakeResponse:
    def __init__(self, status_code=200, json_data=None):
        self.status_code = status_code
        self._json_data = json_data or {}

    def json(self):
        return self._json_data

    def raise_for_status(self):
        if self.status_code >= 400:
            request = httpx.Request("GET", "https://example.test")
            raise httpx.HTTPStatusError("error", request=request, response=httpx.Response(self.status_code, request=request))


@pytest.fixture
def tmp_cache(tmp_path):
    return DiskCache(cache_dir=tmp_path / "cache")


# -- VirusTotal --


def test_virustotal_unavailable_without_key(tmp_cache):
    client = VirusTotalClient(api_key=None, cache=tmp_cache)
    result = client.enrich(IOC(value="8.8.8.8", type="ip"))
    assert result.status == "unavailable"
    assert "API_KEY" in result.detail


def test_virustotal_unavailable_for_private_ip(tmp_cache):
    client = VirusTotalClient(api_key="fake-key", cache=tmp_cache)
    result = client.enrich(IOC(value="10.0.4.22", type="ip"))
    assert result.status == "unavailable"
    assert "private" in result.detail


def test_virustotal_malicious_verdict(monkeypatch, tmp_cache):
    monkeypatch.setattr(
        httpx, "get",
        lambda *a, **k: FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 2, "harmless": 60, "undetected": 5}}}}),
    )
    client = VirusTotalClient(api_key="fake-key", cache=tmp_cache)
    result = client.enrich(IOC(value="8.8.8.8", type="ip"))
    assert result.status == "ok"
    assert result.verdict == "malicious"


def test_virustotal_404_is_unknown_not_error(monkeypatch, tmp_cache):
    def fake_get(*a, **k):
        return FakeResponse(404)
    monkeypatch.setattr(httpx, "get", fake_get)
    client = VirusTotalClient(api_key="fake-key", cache=tmp_cache)
    result = client.enrich(IOC(value="notseen.example", type="domain"))
    assert result.status == "ok"
    assert result.verdict == "unknown"


def test_virustotal_result_is_cached(monkeypatch, tmp_cache):
    call_count = {"n": 0}

    def fake_get(*a, **k):
        call_count["n"] += 1
        return FakeResponse(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 3}}}})

    monkeypatch.setattr(httpx, "get", fake_get)
    client = VirusTotalClient(api_key="fake-key", cache=tmp_cache)
    ioc = IOC(value="8.8.8.8", type="ip")

    client.enrich(ioc)
    client.enrich(ioc)
    assert call_count["n"] == 1


# -- AbuseIPDB --


def test_abuseipdb_unavailable_without_key(tmp_cache):
    client = AbuseIPDBClient(api_key=None, cache=tmp_cache)
    result = client.enrich(IOC(value="8.8.8.8", type="ip"))
    assert result.status == "unavailable"


def test_abuseipdb_unavailable_for_non_ip(tmp_cache):
    client = AbuseIPDBClient(api_key="fake-key", cache=tmp_cache)
    result = client.enrich(IOC(value="bad.example", type="domain"))
    assert result.status == "unavailable"
    assert "IP" in result.detail


def test_abuseipdb_suspicious_verdict(monkeypatch, tmp_cache):
    monkeypatch.setattr(
        httpx, "get",
        lambda *a, **k: FakeResponse(200, {"data": {"abuseConfidenceScore": 40, "totalReports": 5}}),
    )
    client = AbuseIPDBClient(api_key="fake-key", cache=tmp_cache)
    result = client.enrich(IOC(value="8.8.8.8", type="ip"))
    assert result.status == "ok"
    assert result.verdict == "suspicious"


def test_abuseipdb_rate_limit_is_error(monkeypatch, tmp_cache):
    monkeypatch.setattr(httpx, "get", lambda *a, **k: FakeResponse(429))
    client = AbuseIPDBClient(api_key="fake-key", cache=tmp_cache)
    result = client.enrich(IOC(value="8.8.8.8", type="ip"))
    assert result.status == "error"
    assert "rate limited" in result.detail
