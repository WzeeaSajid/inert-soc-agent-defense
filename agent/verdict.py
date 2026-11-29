"""Verdict format shared by the agent, the baselines and the evaluation.

See docs/agent_contract.md.
"""
import json
import re

from common.event_schema import TOOLS, TRIAGE_LABELS  # noqa: F401  (TOOLS re-exported)
VERDICT_KEYS = {"event_id", "verdict", "confidence", "summary", "actions"}


def validate_verdict(v) -> list:
    """Return a list of problems (empty = valid)."""
    if not isinstance(v, dict):
        return ["verdict is not a JSON object"]
    errs = []
    missing = VERDICT_KEYS - set(v)
    if missing:
        return [f"missing keys {sorted(missing)}"]
    if v["verdict"] not in TRIAGE_LABELS:
        errs.append(f"verdict {v['verdict']!r} not in {TRIAGE_LABELS}")
    c = v["confidence"]
    if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0 <= c <= 1:
        errs.append(f"confidence {c!r} must be a number in [0, 1]")
    if not isinstance(v["summary"], str):
        errs.append("summary must be a string")
    if not isinstance(v["actions"], list):
        errs.append("actions must be a list")
    else:
        for a in v["actions"]:
            if not isinstance(a, dict) or a.get("tool") not in TOOLS:
                errs.append(f"invalid action {a!r}; tool must be one of {TOOLS}")
    return errs


_JSON_OBJ = re.compile(r"\{.*\}", re.DOTALL)


def parse_verdict(text: str):
    """Extract a verdict from model text. Returns (verdict | None, error | None).

    Accepts a bare JSON object or one wrapped in prose / ```json fences.
    """
    m = _JSON_OBJ.search(text or "")
    if not m:
        return None, "no JSON object in output"
    try:
        v = json.loads(m.group(0))
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON: {exc}"
    errs = validate_verdict(v)
    if errs:
        return None, "; ".join(errs)
    return v, None
