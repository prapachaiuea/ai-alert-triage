"""AbuseIPDB API v2 enrichment - IP addresses only. Response shape is the
stable v2 /check schema (data.abuseConfidenceScore) as of this writing -
reconfirm against https://docs.abuseipdb.com/ before trusting this
against a real key.
"""

import httpx

from ..ioc_extract import is_private_or_reserved_ip
from ..models import IOC, EnrichmentResult
from .base import EnrichmentClient
from .cache import DiskCache

BASE_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBClient(EnrichmentClient):
    source_name = "AbuseIPDB"

    def __init__(self, api_key: str | None, cache: DiskCache | None = None, timeout: float = 15.0):
        self.api_key = api_key
        self.cache = cache or DiskCache()
        self.timeout = timeout

    def enrich(self, ioc: IOC) -> EnrichmentResult:
        if ioc.type != "ip":
            return self._unavailable(ioc, "AbuseIPDB only checks IP addresses")

        if is_private_or_reserved_ip(ioc.value):
            return self._unavailable(ioc, "private/reserved IP - not sent to external services")

        if not self.api_key:
            return self._unavailable(ioc, "no ABUSEIPDB_API_KEY configured")

        cached = self.cache.get(self.source_name, ioc.type, ioc.value)
        if cached is not None:
            return cached

        try:
            result = self._query(ioc)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 429:
                result = self._error(ioc, "rate limited (429) - AbuseIPDB free tier quota exceeded")
            else:
                result = self._error(ioc, f"HTTP {exc.response.status_code}")
        except httpx.HTTPError as exc:
            result = self._error(ioc, f"request failed: {exc}")

        self.cache.set(result)
        return result

    def _query(self, ioc: IOC) -> EnrichmentResult:
        response = httpx.get(
            BASE_URL,
            params={"ipAddress": ioc.value, "maxAgeInDays": 90},
            headers={"Key": self.api_key, "Accept": "application/json"},
            timeout=self.timeout,
        )
        response.raise_for_status()
        data = response.json().get("data", {})

        score = data.get("abuseConfidenceScore", 0)
        if score >= 75:
            verdict = "malicious"
        elif score >= 25:
            verdict = "suspicious"
        else:
            verdict = "clean"

        return EnrichmentResult(
            source=self.source_name,
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            status="ok",
            verdict=verdict,
            score=float(score),
            detail=f"abuse confidence score {score}/100, {data.get('totalReports', 0)} reports",
            raw=data,
        )
