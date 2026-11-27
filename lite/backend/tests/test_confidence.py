from app.services.intelligence import _confidence

_DEFINITE = {"vulnerable": "POTENTIAL_VIOLATION", "patched": "PROPERTY_HOLDS_WITHIN_MODEL"}


def _answer(evidence, sources=()):
    return {"citations": [{"evidence_ids": list(evidence), "source_ids": list(sources)}]}


def test_high_confidence_needs_definite_verdict_and_two_evidence():
    c = _confidence(_answer(["ev-1", "ev-2"]), _DEFINITE)
    assert c["level"] == "High"
    assert c["evidence_count"] == 2


def test_moderate_with_one_evidence():
    assert _confidence(_answer(["ev-1"]), _DEFINITE)["level"] == "Moderate"


def test_low_when_record_is_inconclusive():
    # No solver statuses => inconclusive => never High/Moderate however much is cited.
    assert _confidence(_answer(["ev-1", "ev-2", "ev-3"]), None)["level"] == "Low"


def test_confidence_never_claims_safety():
    c = _confidence(_answer(["ev-1", "ev-2"]), _DEFINITE)
    assert "safety probability" in c["basis"] and "solver verdict is unchanged" in c["basis"].lower() or "unchanged" in c["basis"]
