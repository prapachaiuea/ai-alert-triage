"""On-disk cache for enrichment results, keyed by (source, ioc_type, value).
Both VirusTotal and AbuseIPDB have low free-tier request limits, so real
lookups are cached indefinitely to avoid repeat runs burning quota. Only
real attempts (status "ok" or "error") are cached - "unavailable" (no API
key configured) is never cached, so adding a key later takes effect
immediately instead of being masked by a stale cached miss.
"""

import hashlib
from pathlib import Path

from ..models import EnrichmentResult

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent.parent.parent / "data" / "cache"


def _cache_key(source: str, ioc_type: str, value: str) -> str:
    raw = f"{source}:{ioc_type}:{value.lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class DiskCache:
    def __init__(self, cache_dir: Path = DEFAULT_CACHE_DIR):
        self.cache_dir = cache_dir

    def get(self, source: str, ioc_type: str, value: str) -> EnrichmentResult | None:
        path = self.cache_dir / f"{_cache_key(source, ioc_type, value)}.json"
        if not path.exists():
            return None
        try:
            return EnrichmentResult.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 - any cache-read failure degrades to "no cache", never crashes
            return None

    def set(self, result: EnrichmentResult) -> None:
        if result.status not in ("ok", "error"):
            return
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path = self.cache_dir / f"{_cache_key(result.source, result.ioc_type, result.ioc_value)}.json"
        path.write_text(result.model_dump_json(), encoding="utf-8")
