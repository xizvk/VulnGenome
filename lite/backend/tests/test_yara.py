import pytest

from app.services.intelligence import (
    _assemble_yara, _fallback_yara, _validate_yara_choice, _yara_candidates,
)

ANALYSIS = {
    "analysis_status": "COMPLETED",
    "artifacts": {
        "vulnerable": {"sha256": "abc123", "analysis": {"functions": [
            {"name": "transfer"}, {"name": "sensitive_sink"}, {"name": "main"}, {"name": "helper_write"}]}},
        "patched": {"sha256": "def456", "analysis": {"functions": [{"name": "transfer"}]}},
    },
    "verification": {"function": "transfer", "call": "sensitive_sink",
                     "vulnerable": {"status": "POTENTIAL_VIOLATION"},
                     "patched": {"status": "PROPERTY_HOLDS_WITHIN_MODEL"}},
}


def test_candidates_prioritise_sink_and_drop_noise():
    c = _yara_candidates(ANALYSIS)
    assert c[:2] == ["transfer", "sensitive_sink"]  # verification function/call come first
    assert "main" not in c                           # generic symbol dropped
    assert "helper_write" in c


def test_assembled_rule_is_well_formed_and_grounded():
    rule = _assemble_yara("VulnGenome_demo", "A draft rule.", ["transfer", "sensitive_sink"], "abc123", "POTENTIAL_VIOLATION")
    assert rule.startswith("rule VulnGenome_demo")
    assert 'uint32(0) == 0x464c457f' in rule and "all of them" in rule
    assert '$s1 = "transfer" ascii' in rule and '$s2 = "sensitive_sink" ascii' in rule
    assert 'reference_sha256 = "abc123"' in rule


def test_assemble_escapes_quotes_in_description():
    rule = _assemble_yara("r", 'he said "hi"', ["transfer"], "", "COMPLETED")
    assert r'\"hi\"' in rule


def test_validate_rejects_string_outside_candidates():
    with pytest.raises(ValueError):
        _validate_yara_choice({"rule_name": "R_one", "description": "x", "strings": ["not_a_symbol"]}, ["transfer"])


def test_validate_accepts_subset():
    choice = _validate_yara_choice(
        {"rule_name": "R_one", "description": "x", "strings": ["transfer"], "rationale": "y"}, ["transfer", "sensitive_sink"])
    assert choice["strings"] == ["transfer"] and choice["name"] == "R_one"


def test_fallback_names_from_verification():
    fb = _fallback_yara(ANALYSIS, _yara_candidates(ANALYSIS), "abc123", "POTENTIAL_VIOLATION")
    assert "transfer_sensitive_sink" in fb["rule"]
    assert fb["chosen"][:2] == ["transfer", "sensitive_sink"]
