"""VirusTotal API v3 enrichment. Endpoint/response shape is the stable,
long-documented v3 schema (last_analysis_stats) as of this writing - if
VirusTotal changes it, reconfirm against https://docs.virustotal.com/reference
before trusting this against a real key.
"""

import base64

import httpx

from ..ioc_extract import is_private_or_reserved_ip
from ..models import IOC, EnrichmentResult
from .base import EnrichmentClient
from .cache import DiskCache

BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalClient(EnrichmentClient):
    source_name = "VirusTotal"

    def __init__(self, api_key: str | None, cache: DiskCache | None = None, timeout: float = 15.0):
        self.api_key = api_key
        self.cache = cache or DiskCache()
        self.timeout = timeout

    def enrich(self, ioc: IOC) -> EnrichmentResult:
        if ioc.type == "ip" and is_private_or_reserved_ip(ioc.value):
            return self._unavailable(ioc, "private/reserved IP - not sent to external services")

        if not self.api_key:
            return self._unavailable(ioc, "no VIRUSTOTAL_API_KEY configured")

        cached = self.cache.get(self.source_name, ioc.type, ioc.value)
        if cached is not None:
            return cached

        try:
            result = self._query(ioc)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                result = EnrichmentResult(
                    source=self.source_name, ioc_value=ioc.value, ioc_type=ioc.type,
                    status="ok", verdict="unknown", detail="not previously seen by VirusTotal",
                )
            elif exc.response.status_code == 429:
                result = self._error(ioc, "rate limited (429) - VirusTotal free tier quota exceeded")
            else:
                result = self._error(ioc, f"HTTP {exc.response.status_code}")
        except httpx.HTTPError as exc:
            result = self._error(ioc, f"request failed: {exc}")

        self.cache.set(result)
        return result

    def _query(self, ioc: IOC) -> EnrichmentResult:
        path, ioc_id = self._endpoint(ioc)
        response = httpx.get(
            f"{BASE_URL}/{path}/{ioc_id}",
            headers={"x-apikey": self.api_key},
            timeout=self.timeout,
        )
        response.raise_for_status()
        payload = response.json()

        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        if malicious > 0:
            verdict = "malicious"
        elif suspicious > 0:
            verdict = "suspicious"
        else:
            verdict = "clean"

        return EnrichmentResult(
            source=self.source_name,
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            status="ok",
            verdict=verdict,
            score=float(malicious),
            detail=f"{malicious} malicious / {suspicious} suspicious of {sum(stats.values()) or 'N/A'} engines",
            raw=stats,
        )

    @staticmethod
    def _endpoint(ioc: IOC) -> tuple[str, str]:
        if ioc.type == "ip":
            return "ip_addresses", ioc.value
        if ioc.type == "domain":
            return "domains", ioc.value
        if ioc.type == "url":
            url_id = base64.urlsafe_b64encode(ioc.value.encode()).decode().rstrip("=")
            return "urls", url_id
        return "files", ioc.value  # md5/sha1/sha256
