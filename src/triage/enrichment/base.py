from abc import ABC, abstractmethod

from ..models import IOC, EnrichmentResult


class EnrichmentClient(ABC):
    """One enrichment source. Every implementation must degrade gracefully:
    a missing API key or a failed request returns an EnrichmentResult with
    status "unavailable"/"error" - it never raises out of enrich() and
    never takes down the rest of the pipeline.
    """

    source_name: str

    @abstractmethod
    def enrich(self, ioc: IOC) -> EnrichmentResult: ...

    def _unavailable(self, ioc: IOC, reason: str) -> EnrichmentResult:
        return EnrichmentResult(
            source=self.source_name,
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            status="unavailable",
            detail=reason,
        )

    def _error(self, ioc: IOC, detail: str) -> EnrichmentResult:
        return EnrichmentResult(
            source=self.source_name,
            ioc_value=ioc.value,
            ioc_type=ioc.type,
            status="error",
            detail=detail,
        )
