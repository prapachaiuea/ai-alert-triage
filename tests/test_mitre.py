from pathlib import Path

from triage.mitre import validate_technique

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "attack_fixture.json"
MISSING_PATH = Path(__file__).resolve().parent / "fixtures" / "does_not_exist.json"


def test_validates_a_real_technique():
    info = validate_technique("T1059", attack_data_path=FIXTURE_PATH)
    assert info.status == "mapped"
    assert info.name == "Command and Scripting Interpreter"
    assert "Execution" in info.tactics


def test_validates_case_insensitively_and_trims_whitespace():
    info = validate_technique("  t1110  ", attack_data_path=FIXTURE_PATH)
    assert info.status == "mapped"
    assert info.id == "T1110"
    assert info.name == "Brute Force"


def test_unknown_technique_id_is_unmapped_not_crashed():
    info = validate_technique("T9999", attack_data_path=FIXTURE_PATH)
    assert info.status == "unmapped"
    assert info.name is None


def test_none_technique_id_is_unmapped():
    info = validate_technique(None, attack_data_path=FIXTURE_PATH)
    assert info.status == "unmapped"


def test_missing_attack_data_file_is_unavailable_not_crashed():
    info = validate_technique("T1059", attack_data_path=MISSING_PATH)
    assert info.status == "unavailable"
    assert info.id == "T1059"
