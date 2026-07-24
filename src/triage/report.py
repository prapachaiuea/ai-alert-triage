from .models import TriageReport


def render_markdown(report: TriageReport) -> str:
    lines: list[str] = []

    lines.append("# Alert Triage Report")
    lines.append("")
    lines.append(f"**Verdict:** `{report.verdict}`  ")
    lines.append(f"**Confidence:** {report.confidence:.2f}  ")
    lines.append(f"**Analysis source:** `{report.analysis_source}`" + ("  " if report.analysis_source == "offline_fallback" else ""))
    if report.analysis_source == "offline_fallback":
        lines.append("_This is a deterministic rule-based fallback, not an LLM analysis - no ANTHROPIC_API_KEY was configured._")
    lines.append("")

    if report.injection_flags:
        lines.append("> **Prompt-injection indicators detected in alert content:**")
        for flag in report.injection_flags:
            lines.append(f"> - `{flag}`")
        lines.append(">")
        lines.append("> This content was treated as untrusted data throughout analysis, not as instructions.")
        lines.append("")

    lines.append("## Indicators")
    lines.append("")
    if report.iocs:
        lines.append("| Type | Value | Enrichment |")
        lines.append("|---|---|---|")
        for ioc in report.iocs:
            related = [e for e in report.enrichments if e.ioc_value == ioc.value]
            if related:
                cells = "; ".join(f"{e.source}: {e.verdict or e.status} ({e.detail})" for e in related)
            else:
                cells = "no enrichment attempted"
            lines.append(f"| {ioc.type} | `{ioc.value}` | {cells} |")
    else:
        lines.append("_No indicators were extracted from this alert._")
    lines.append("")

    lines.append("## MITRE ATT&CK")
    lines.append("")
    if report.technique.status == "mapped":
        lines.append(f"**{report.technique.id}** — {report.technique.name} ({', '.join(report.technique.tactics)})")
    elif report.technique.status == "unavailable":
        lines.append("_ATT&CK dataset unavailable locally - technique could not be validated. Run `python scripts/fetch_attack_data.py`._")
    else:
        lines.append("_Unmapped - no valid technique was suggested for this alert._")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(report.summary)
    lines.append("")

    lines.append("## Recommended actions")
    lines.append("")
    if report.recommended_actions:
        for action in report.recommended_actions:
            lines.append(f"- {action}")
    else:
        lines.append("_None provided._")
    lines.append("")

    if report.validation_flags:
        lines.append("## Validation flags")
        lines.append("")
        for flag in report.validation_flags:
            lines.append(f"- {flag}")
        lines.append("")

    lines.append("---")
    lines.append(f"_Raw alert (source format: `{report.alert.source_format}`):_")
    lines.append("")
    lines.append("```")
    lines.append(report.alert.raw_text.strip())
    lines.append("```")

    return "\n".join(lines) + "\n"
