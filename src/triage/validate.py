"""Anti-hallucination checks on the LLM's (or offline analyzer's) output.
The model's prose is never trusted at face value - these checks cross-
reference it against the real extracted/validated data. Findings become
validation_flags on the report; they don't silently rewrite the output.
"""

from .ioc_extract import extract_iocs
from .models import IOC, TechniqueInfo


def validate_analysis(
    summary: str,
    verdict: str,
    confidence: float,
    iocs: list[IOC],
    technique: TechniqueInfo,
) -> list[str]:
    flags: list[str] = []
    real_values = {ioc.value.lower() for ioc in iocs}

    for mentioned in extract_iocs(summary):
        if mentioned.value.lower() not in real_values:
            flags.append(
                f"Summary references '{mentioned.value}', which was not among the "
                "indicators actually extracted from this alert - possible fabrication."
            )

    if technique.status == "unmapped" and technique.id:
        flags.append(f"Suggested technique '{technique.id}' is not a recognized ATT&CK ID and was discarded.")
    elif technique.status == "unavailable":
        flags.append("ATT&CK dataset was unavailable locally - the suggested technique could not be validated.")

    if verdict == "true_positive" and confidence < 0.3:
        flags.append("Verdict is true_positive but confidence is very low - inconsistent, flagged for review.")
    if verdict == "false_positive" and confidence < 0.3:
        flags.append("Verdict is false_positive but confidence is very low - inconsistent, flagged for review.")

    return flags
