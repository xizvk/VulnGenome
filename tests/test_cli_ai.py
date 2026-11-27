from pathlib import Path

import pytest

from vulngenome.cli import main

DEMO = Path(__file__).resolve().parents[1] / "lite" / "examples" / "demo-investigation.json"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    # An empty key is never overridden by lite/.env, so the analyst falls back to the
    # deterministic local analyst: no network, stable output.
    monkeypatch.setenv("OPENAI_API_KEY", "")


def test_ask_answers_with_confidence_offline(capsys):
    assert main(["ask", str(DEMO), "Is the program safe?"]) == 0
    out = capsys.readouterr().out
    assert "local analyst" in out
    assert "confidence" in out
    assert "cannot change the solver verdict" in out


def test_yara_prints_bare_rule_and_writes_file(tmp_path, capsys):
    target = tmp_path / "rule.yar"
    assert main(["yara", str(DEMO), "--out", str(target)]) == 0
    stdout = capsys.readouterr().out.strip()
    assert stdout.startswith("rule VulnGenome_")  # stdout carries only the rule
    rule = target.read_text()
    assert '"transfer"' in rule and '"sensitive_sink"' in rule
    assert "uint32(0) == 0x464c457f" in rule


def test_ai_commands_reject_a_non_record(tmp_path):
    bad = tmp_path / "not-a-record.json"
    bad.write_text("{}")
    assert main(["ask", str(bad), "anything"]) == 2
    assert main(["yara", str(bad)]) == 2


def test_ask_requires_a_question():
    assert main(["ask", str(DEMO), "   "]) == 2
