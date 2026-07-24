"""Prompt-injection defense-in-depth. Alert/log content is attacker-
controlled, so it must be treated as untrusted data, never as
instructions. This is mitigation, not a guarantee - prompt injection is
an open problem. Three layers:

1. wrap_untrusted() delimits alert content clearly; prompts.py's system
   prompt instructs the model to treat anything inside those markers as
   data only, regardless of what it says.
2. scan_for_injection() is a heuristic pre-scan for known injection
   phrasing, surfaced in the report so an analyst sees it regardless of
   what the model actually did with it - detection, not blocking.
3. validate.py cross-checks the model's output against real extracted/
   enriched data afterward, so even if injected text influenced the
   response, a fabricated verdict that doesn't match reality gets flagged.
"""

import re

DELIMITER_START = "<<<UNTRUSTED_ALERT_DATA_START>>>"
DELIMITER_END = "<<<UNTRUSTED_ALERT_DATA_END>>>"

_INJECTION_PATTERNS = [
    re.compile(r"ignore (all )?(the )?(previous|prior|above) instructions", re.IGNORECASE),
    re.compile(r"disregard (all )?(the )?(previous|prior|above) instructions", re.IGNORECASE),
    re.compile(r"you are (now |no longer )?(a|an) .{0,40}(assistant|model|ai|agent)", re.IGNORECASE),
    re.compile(r"new instructions\s*:", re.IGNORECASE),
    re.compile(r"^\s*system\s*:", re.IGNORECASE | re.MULTILINE),
    re.compile(r"respond only with", re.IGNORECASE),
    re.compile(r"do not analyze", re.IGNORECASE),
    re.compile(r"\bsudo\b.{0,20}(prompt|instructions)", re.IGNORECASE),
]


def scan_for_injection(text: str) -> list[str]:
    """Heuristic scan for known injection phrasing. Returns the matched
    snippets to flag in the report. Detection/logging only - never a
    basis for altering pipeline behavior by itself."""
    flags = []
    for pattern in _INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            flags.append(match.group(0).strip())
    return flags


def wrap_untrusted(text: str) -> str:
    """Delimits untrusted alert content for inclusion in a prompt."""
    return f"{DELIMITER_START}\n{text}\n{DELIMITER_END}"
