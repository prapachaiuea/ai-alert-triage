from triage.models import IOC, TechniqueInfo
from triage.validate import validate_analysis

REAL_IOCS = [IOC(value="203.0.113.55", type="ip"), IOC(value="bad.example.com", type="domain")]
MAPPED_TECHNIQUE = TechniqueInfo(id="T1059", name="Command and Scripting Interpreter", tactics=["Execution"], status="mapped")


def test_no_flags_for_clean_grounded_summary():
    summary = "Connection to 203.0.113.55 was flagged malicious by threat intel."
    flags = validate_analysis(summary, "true_positive", 0.8, REAL_IOCS, MAPPED_TECHNIQUE)
    assert flags == []


def test_flags_fabricated_ioc_not_in_extracted_list():
    summary = "Connection to 198.51.100.99 was flagged malicious."  # not in REAL_IOCS
    flags = validate_analysis(summary, "true_positive", 0.8, REAL_IOCS, MAPPED_TECHNIQUE)
    assert any("198.51.100.99" in f for f in flags)


def test_flags_unmapped_technique_id():
    bad_technique = TechniqueInfo(id="T9999", status="unmapped")
    flags = validate_analysis("summary text", "needs_review", 0.5, REAL_IOCS, bad_technique)
    assert any("T9999" in f for f in flags)


def test_flags_unavailable_attack_dataset():
    unavailable = TechniqueInfo(id="T1059", status="unavailable")
    flags = validate_analysis("summary text", "needs_review", 0.5, REAL_IOCS, unavailable)
    assert any("unavailable" in f for f in flags)


def test_flags_inconsistent_true_positive_low_confidence():
    flags = validate_analysis("summary text", "true_positive", 0.1, REAL_IOCS, MAPPED_TECHNIQUE)
    assert any("inconsistent" in f for f in flags)


def test_no_flag_when_no_technique_suggested():
    unmapped_none = TechniqueInfo(status="unmapped")  # id is None - nothing to discard
    flags = validate_analysis("summary text", "needs_review", 0.5, REAL_IOCS, unmapped_none)
    assert flags == []
