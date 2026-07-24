from triage.llm.client import (
    AnthropicClient,
    OfflineAnalyzer,
    _parse_json_response,
    get_client,
)
from triage.models import IOC, EnrichmentResult


def _enrichment(status="ok", verdict=None, source="VirusTotal", value="1.2.3.4"):
    return EnrichmentResult(source=source, ioc_value=value, ioc_type="ip", status=status, verdict=verdict)


# -- get_client factory --


def test_get_client_returns_offline_analyzer_without_key():
    client = get_client(api_key=None)
    assert isinstance(client, OfflineAnalyzer)


def test_get_client_returns_anthropic_client_with_key():
    client = get_client(api_key="fake-key-not-used")
    assert isinstance(client, AnthropicClient)


# -- OfflineAnalyzer: conservative by design --


def test_offline_analyzer_malicious_signal_is_true_positive():
    analyzer = OfflineAnalyzer()
    result = analyzer.analyze("alert text", [IOC(value="1.2.3.4", type="ip")], [_enrichment(verdict="malicious")])
    assert result["verdict"] == "true_positive"
    assert result["suggested_technique_id"] is None
    assert 0 < result["confidence"] <= 1


def test_offline_analyzer_suspicious_signal_is_needs_review_not_true_positive():
    analyzer = OfflineAnalyzer()
    result = analyzer.analyze("alert text", [], [_enrichment(verdict="suspicious")])
    assert result["verdict"] == "needs_review"
    assert result["suggested_technique_id"] is None


def test_offline_analyzer_all_clean_is_needs_review_not_false_positive():
    """Conservative-by-design: even when nothing looks bad, the offline
    fallback must not confidently declare false_positive on its own."""
    analyzer = OfflineAnalyzer()
    result = analyzer.analyze("alert text", [], [_enrichment(verdict="clean")])
    assert result["verdict"] == "needs_review"
    assert result["confidence"] < 0.5


def test_offline_analyzer_no_enrichment_data_is_low_confidence_needs_review():
    analyzer = OfflineAnalyzer()
    result = analyzer.analyze("alert text", [], [_enrichment(status="unavailable")])
    assert result["verdict"] == "needs_review"
    assert result["confidence"] < 0.3
    assert result["suggested_technique_id"] is None


def test_offline_analyzer_never_suggests_a_technique():
    analyzer = OfflineAnalyzer()
    for enrichments in ([_enrichment(verdict="malicious")], [_enrichment(verdict="suspicious")], []):
        result = analyzer.analyze("x", [], enrichments)
        assert result["suggested_technique_id"] is None


# -- JSON response parsing --


def test_parse_json_response_plain():
    result = _parse_json_response('{"summary": "ok", "verdict": "true_positive", "confidence": 0.8, "suggested_technique_id": "T1059", "recommended_actions": []}')
    assert result["verdict"] == "true_positive"


def test_parse_json_response_strips_markdown_fence():
    text = '```json\n{"summary": "ok", "verdict": "needs_review", "confidence": 0.5, "suggested_technique_id": null, "recommended_actions": []}\n```'
    result = _parse_json_response(text)
    assert result["verdict"] == "needs_review"


def test_parse_json_response_malformed_degrades_gracefully():
    result = _parse_json_response("not json at all, sorry")
    assert result["verdict"] == "needs_review"
    assert result["confidence"] < 0.2
