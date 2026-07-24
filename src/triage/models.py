from typing import Any, Literal

from pydantic import BaseModel, Field

IocType = Literal["ip", "domain", "url", "md5", "sha1", "sha256"]
EnrichmentStatus = Literal["ok", "unavailable", "error"]
TechniqueStatus = Literal["mapped", "unmapped", "unavailable"]
Verdict = Literal["true_positive", "false_positive", "needs_review"]
AnalysisSource = Literal["anthropic", "offline_fallback"]


class Alert(BaseModel):
    """A parsed security alert, from either structured JSON or a raw log line."""

    raw_text: str
    source_format: Literal["json", "raw"]
    fields: dict[str, Any] = Field(default_factory=dict)


class IOC(BaseModel):
    """An indicator of compromise extracted from an alert."""

    value: str
    type: IocType
    was_defanged: bool = False


class EnrichmentResult(BaseModel):
    """Result of checking one IOC against one threat-intel source.

    status="unavailable" means the source was never queried (no API key,
    or a fetch/cache failure) - not that the indicator was checked and
    found clean. This distinction matters: a missing lookup and a clean
    verdict must never be presented the same way.
    """

    source: str
    ioc_value: str
    ioc_type: IocType
    status: EnrichmentStatus
    verdict: str | None = None
    score: float | None = None
    detail: str | None = None
    raw: dict[str, Any] | None = None


class TechniqueInfo(BaseModel):
    """A MITRE ATT&CK technique, validated against the cached dataset.

    status="unmapped" covers both "the LLM/offline analyzer didn't suggest
    one" and "it suggested an ID that doesn't exist" - both cases must
    not be presented as a confident mapping. status="unavailable" means
    the ATT&CK dataset itself couldn't be loaded, so no validation was
    even possible.
    """

    id: str | None = None
    name: str | None = None
    tactics: list[str] = Field(default_factory=list)
    status: TechniqueStatus


class TriageReport(BaseModel):
    """The final output: everything needed to render the Markdown report."""

    alert: Alert
    iocs: list[IOC]
    enrichments: list[EnrichmentResult]
    technique: TechniqueInfo
    summary: str
    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    recommended_actions: list[str]
    analysis_source: AnalysisSource
    injection_flags: list[str] = Field(default_factory=list)
    validation_flags: list[str] = Field(default_factory=list)
