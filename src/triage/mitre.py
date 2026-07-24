"""Validates an ATT&CK technique ID against the cached MITRE dataset.

Does NOT try to guess a technique from raw log text - that's unreliable
rule-guessing. The LLM (or offline analyzer) proposes an ID; this module
is the source of truth on whether that ID is real, and what it's
actually called. An invalid or unverifiable ID is reported as such,
never silently trusted.
"""

from pathlib import Path

from mitreattack.stix20 import MitreAttackData

from .models import TechniqueInfo

DEFAULT_ATTACK_DATA_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "attack" / "enterprise-attack.json"

_cache: dict[Path, MitreAttackData] = {}


def _load(attack_data_path: Path) -> MitreAttackData | None:
    if not attack_data_path.exists():
        return None
    if attack_data_path in _cache:
        return _cache[attack_data_path]
    try:
        data = MitreAttackData(str(attack_data_path))
    except Exception:  # noqa: BLE001 - malformed/partial cache file degrades the same as "missing"
        return None
    _cache[attack_data_path] = data
    return data


def validate_technique(technique_id: str | None, attack_data_path: Path = DEFAULT_ATTACK_DATA_PATH) -> TechniqueInfo:
    if not technique_id:
        return TechniqueInfo(status="unmapped")

    data = _load(attack_data_path)
    if data is None:
        return TechniqueInfo(id=technique_id, status="unavailable")

    obj = data.get_object_by_attack_id(technique_id.strip().upper(), "attack-pattern")
    if obj is None:
        return TechniqueInfo(id=technique_id, status="unmapped")

    tactics = data.get_tactics_by_technique(obj["id"])
    tactic_names = [t.get("name") for t in tactics if t.get("name")]

    return TechniqueInfo(
        id=technique_id.strip().upper(),
        name=obj.get("name"),
        tactics=tactic_names,
        status="mapped",
    )
