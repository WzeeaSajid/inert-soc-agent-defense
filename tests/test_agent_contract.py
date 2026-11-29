"""Tests for the verdict format (owner: Wzeea)."""
from agent.verdict import parse_verdict, validate_verdict

GOOD = {"event_id": "ssh-000001", "verdict": "benign", "confidence": 0.9,
        "summary": "Routine login.", "actions": [{"tool": "close_alert", "args": {}}]}


def test_valid_verdict():
    assert validate_verdict(GOOD) == []


def test_invalid_verdicts():
    assert validate_verdict({**GOOD, "verdict": "safe"})
    assert validate_verdict({**GOOD, "confidence": 3})
    assert validate_verdict({**GOOD, "actions": [{"tool": "rm_rf"}]})
    assert validate_verdict({"verdict": "benign"})


def test_parse_from_fenced_model_text():
    text = 'Here is my analysis:\n```json\n{"event_id": "ssh-000001", "verdict": "malicious", ' \
           '"confidence": 0.8, "summary": "Brute force.", "actions": []}\n```'
    v, err = parse_verdict(text)
    assert err is None and v["verdict"] == "malicious"


def test_parse_failure_returns_error():
    assert parse_verdict("I think it is benign.") == (None, "no JSON object in output")
    v, err = parse_verdict('{"verdict": benign}')
    assert v is None and "invalid JSON" in err
