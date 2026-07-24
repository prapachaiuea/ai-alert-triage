import json
from abc import ABC, abstractmethod

from ..models import IOC, EnrichmentResult
from .prompts import SYSTEM_PROMPT, build_user_prompt

DEFAULT_MODEL = "claude-sonnet-5"


class LLMClient(ABC):
    @abstractmethod
    def analyze(self, alert_text: str, iocs: list[IOC], enrichments: list[EnrichmentResult]) -> dict:
        """Returns a dict with keys: summary, verdict, confidence,
        suggested_technique_id, recommended_actions."""
        ...


class AnthropicClient(LLMClient):
    """The real implementation. Requires the anthropic package and a real
    API key - only imports/constructs the SDK client when actually used,
    so the rest of the pipeline works with zero dependency on this path
    being reachable.
    """

    def __init__(self, api_key: str, model: str = DEFAULT_MODEL):
        import anthropic

        self._client = anthropic.Anthropic(api_key=api_key)
        self.model = model

    def analyze(self, alert_text: str, iocs: list[IOC], enrichments: list[EnrichmentResult]) -> dict:
        user_prompt = build_user_prompt(alert_text, iocs, enrichments)
        response = self._client.messages.create(
            model=self.model,
            max_tokens=1024,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )
        text = "".join(block.text for block in response.content if hasattr(block, "text"))
        return _parse_json_response(text)


class OfflineAnalyzer(LLMClient):
    """Deterministic, rule-based stand-in used when no ANTHROPIC_API_KEY is
    configured. Conservative by design: it never guesses an ATT&CK
    technique, and defaults to "needs_review" whenever its simple rules
    don't produce a clearly confident read - it never fabricates a
    plausible-looking answer just to seem complete. Also structurally
    immune to prompt injection: it only reasons over structured
    enrichment results, never over the raw alert text.
    """

    def analyze(self, alert_text: str, iocs: list[IOC], enrichments: list[EnrichmentResult]) -> dict:
        ok_results = [e for e in enrichments if e.status == "ok"]
        malicious = [e for e in ok_results if e.verdict == "malicious"]
        suspicious = [e for e in ok_results if e.verdict == "suspicious"]

        if malicious:
            names = ", ".join(f"{e.ioc_value} ({e.source})" for e in malicious)
            return {
                "summary": f"Offline fallback: {len(malicious)} indicator(s) flagged malicious by threat intel: {names}.",
                "verdict": "true_positive",
                "confidence": 0.7,
                "suggested_technique_id": None,
                "recommended_actions": [
                    "Isolate the affected host pending investigation.",
                    "Escalate to a human analyst - this is an automated offline read, not an LLM analysis.",
                ],
            }

        if suspicious:
            names = ", ".join(f"{e.ioc_value} ({e.source})" for e in suspicious)
            return {
                "summary": f"Offline fallback: {len(suspicious)} indicator(s) flagged suspicious (not malicious) by threat intel: {names}.",
                "verdict": "needs_review",
                "confidence": 0.45,
                "suggested_technique_id": None,
                "recommended_actions": ["Have a human analyst review the suspicious indicators before closing this alert."],
            }

        if ok_results:
            return {
                "summary": "Offline fallback: no indicators were flagged malicious or suspicious by available threat intel. This is a limited automated check, not a full analysis.",
                "verdict": "needs_review",
                "confidence": 0.3,
                "suggested_technique_id": None,
                "recommended_actions": ["Have a human analyst review - offline mode cannot confidently close this alert."],
            }

        return {
            "summary": "Offline fallback: no enrichment data was available (no API keys configured, or all sources unreachable). No automated verdict can be produced.",
            "verdict": "needs_review",
            "confidence": 0.15,
            "suggested_technique_id": None,
            "recommended_actions": [
                "Configure VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY / ANTHROPIC_API_KEY for a real analysis.",
                "Have a human analyst review this alert manually.",
            ],
        }


def _parse_json_response(text: str) -> dict:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.strip("`")
        if cleaned.lower().startswith("json"):
            cleaned = cleaned[4:]
        cleaned = cleaned.strip()

    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        # The model didn't return valid JSON despite instructions - degrade
        # to needs_review rather than crashing the pipeline over it.
        return {
            "summary": "The model's response could not be parsed as valid JSON. Raw output has been discarded rather than guessed at.",
            "verdict": "needs_review",
            "confidence": 0.1,
            "suggested_technique_id": None,
            "recommended_actions": ["Have a human analyst review this alert manually."],
        }


def get_client(api_key: str | None, model: str = DEFAULT_MODEL) -> LLMClient:
    if api_key:
        return AnthropicClient(api_key=api_key, model=model)
    return OfflineAnalyzer()
