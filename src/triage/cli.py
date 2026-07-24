import os
from pathlib import Path

import typer
from dotenv import load_dotenv

from .enrichment.abuseipdb import AbuseIPDBClient
from .enrichment.cache import DiskCache
from .enrichment.virustotal import VirusTotalClient
from .ioc_extract import extract_iocs
from .llm.client import get_client
from .llm.guard import scan_for_injection
from .mitre import validate_technique
from .models import Alert, TriageReport
from .parser import parse_alert
from .report import render_markdown
from .validate import validate_analysis

app = typer.Typer(add_completion=False, help="AI-assisted first-pass triage for a single security alert.")

_VALID_VERDICTS = {"true_positive", "false_positive", "needs_review"}


def _sanitize_analysis(analysis: dict) -> dict:
    """The LLM (or a bug in the offline path) could in principle return a
    verdict/confidence outside the allowed range - never let that crash
    report construction. Clamp/replace with the safest default instead.
    """
    verdict = analysis.get("verdict")
    if verdict not in _VALID_VERDICTS:
        verdict = "needs_review"

    try:
        confidence = float(analysis.get("confidence", 0.0))
    except (TypeError, ValueError):
        confidence = 0.0
    confidence = max(0.0, min(1.0, confidence))

    return {
        "summary": str(analysis.get("summary") or "(no summary provided)"),
        "verdict": verdict,
        "confidence": confidence,
        "suggested_technique_id": analysis.get("suggested_technique_id"),
        "recommended_actions": [str(a) for a in (analysis.get("recommended_actions") or [])],
    }


def run_pipeline(alert: Alert) -> TriageReport:
    iocs = extract_iocs(alert.raw_text)
    injection_flags = scan_for_injection(alert.raw_text)

    cache = DiskCache()
    vt_client = VirusTotalClient(api_key=os.getenv("VIRUSTOTAL_API_KEY"), cache=cache)
    abuse_client = AbuseIPDBClient(api_key=os.getenv("ABUSEIPDB_API_KEY"), cache=cache)

    enrichments = []
    for ioc in iocs:
        enrichments.append(vt_client.enrich(ioc))
        if ioc.type == "ip":
            enrichments.append(abuse_client.enrich(ioc))

    anthropic_key = os.getenv("ANTHROPIC_API_KEY")
    llm_client = get_client(api_key=anthropic_key)
    raw_analysis = llm_client.analyze(alert.raw_text, iocs, enrichments)
    analysis = _sanitize_analysis(raw_analysis)

    technique = validate_technique(analysis["suggested_technique_id"])

    validation_flags = validate_analysis(
        summary=analysis["summary"],
        verdict=analysis["verdict"],
        confidence=analysis["confidence"],
        iocs=iocs,
        technique=technique,
    )

    return TriageReport(
        alert=alert,
        iocs=iocs,
        enrichments=enrichments,
        technique=technique,
        summary=analysis["summary"],
        verdict=analysis["verdict"],
        confidence=analysis["confidence"],
        recommended_actions=analysis["recommended_actions"],
        analysis_source="anthropic" if anthropic_key else "offline_fallback",
        injection_flags=injection_flags,
        validation_flags=validation_flags,
    )


@app.command()
def triage(
    input: Path = typer.Option(None, "--input", "-i", help="Path to a JSON alert file"),
    raw: str = typer.Option(None, "--raw", help="Raw log line to analyze"),
    output: Path = typer.Option(None, "--output", "-o", help="Write the report to this file instead of stdout"),
):
    """Analyze one alert and produce a Markdown triage report."""
    load_dotenv()

    if input is None and raw is None:
        typer.echo('Error: provide --input <file> or --raw "<log line>"', err=True)
        raise typer.Exit(code=1)
    if input is not None and raw is not None:
        typer.echo("Error: provide only one of --input or --raw, not both", err=True)
        raise typer.Exit(code=1)

    if input is not None:
        if not input.exists():
            typer.echo(f"Error: {input} does not exist", err=True)
            raise typer.Exit(code=1)
        raw_text = input.read_text(encoding="utf-8")
    else:
        raw_text = raw

    try:
        alert = parse_alert(raw_text)
    except ValueError as exc:
        typer.echo(f"Error parsing alert: {exc}", err=True)
        raise typer.Exit(code=1)

    report = run_pipeline(alert)
    markdown = render_markdown(report)

    if output is not None:
        output.write_text(markdown, encoding="utf-8")
        typer.echo(f"Report written to {output}")
    else:
        typer.echo(markdown)


if __name__ == "__main__":
    app()
