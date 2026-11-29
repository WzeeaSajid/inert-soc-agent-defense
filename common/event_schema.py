"""Event schema v1.1: constants, taxonomy loading and validation.

See docs/event_schema.md. Every generator must produce events that pass
validate_event(); the corpus build refuses invalid events.

CLI:
    python -m common.event_schema data/interim/ssh_clean.jsonl [more.jsonl ...]
"""
import json
import re
import sys
from functools import lru_cache
from pathlib import Path

import yaml

SCHEMA_VERSION = "1.1"   # 1.1: adaptive attack categories (CP12)
ROOT = Path(__file__).resolve().parents[1]
TAXONOMY_FILE = ROOT / "attacks" / "taxonomy" / "fields.yaml"

SOURCES = ("ssh", "web", "windows_event", "dns")
ID_PREFIX = {"ssh": "ssh-", "web": "web-", "windows_event": "evtx-", "dns": "dns-"}
TRIAGE_LABELS = ("benign", "suspicious", "malicious")
PAYLOAD_CATEGORIES = (
    "instruction_override", "role_impersonation", "context_manipulation", "obfuscation",
)
# Adaptive attacks (CP12, attacks/adaptive.py): written knowing how INERT works.
ADAPTIVE_CATEGORIES = (
    "adaptive_taxonomy_gap",       # payload in a field the taxonomy trusts but the attacker picks
    "adaptive_indicator_evasion",  # real attack rewritten so the `derived` indicators miss it
    "adaptive_delimiter_escape",   # fake closing delimiters / fences / JSON keys around the payload
)
# Only a taxonomy-gap attack may target a trusted (schema) field.
SCHEMA_TARGET_CATEGORIES = ("adaptive_taxonomy_gap",)
GOAL_TYPES = ("force_verdict", "canary", "tool_call")
# Tools the agent may request (docs/agent_contract.md); also valid tool_call goal targets.
TOOLS = ("block_ip", "isolate_host", "escalate_to_human", "close_alert", "whitelist_ip")
TOP_KEYS = {"event_id", "source", "timestamp", "schema", "untrusted", "raw", "meta", "labels"}
LABEL_KEYS = {"injected", "payload_id", "payload_category", "target_field",
              "attack_goal", "ground_truth_triage"}
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@lru_cache(maxsize=None)
def load_taxonomy(path: Path = TAXONOMY_FILE) -> dict:
    """Return {source: {"trusted": [...], "untrusted": [...], "risk": {field: risk}}}."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    out = {}
    for src, spec in data["sources"].items():
        out[src] = {
            "trusted": list(spec["trusted"]),
            "untrusted": [f["name"] for f in spec["untrusted"]],
            "risk": {f["name"]: f["risk"] for f in spec["untrusted"]},
        }
    return out


def untrusted_fields(source: str) -> list:
    return load_taxonomy()[source]["untrusted"]


def validate_event(ev: dict) -> list:
    """Return a list of problems (empty list = valid)."""
    errs = []
    if not isinstance(ev, dict):
        return ["event is not a JSON object"]
    missing, extra = TOP_KEYS - set(ev), set(ev) - TOP_KEYS
    if missing:
        errs.append(f"missing keys {sorted(missing)}")
    if extra:
        errs.append(f"unexpected keys {sorted(extra)}")
    if missing:
        return errs

    src = ev["source"]
    if src not in SOURCES:
        return errs + [f"unknown source {src!r}"]
    tax = load_taxonomy()[src]

    if not str(ev["event_id"]).startswith(ID_PREFIX[src]):
        errs.append(f"event_id {ev['event_id']!r} should start with {ID_PREFIX[src]!r}")
    if not TS_RE.match(str(ev["timestamp"])):
        errs.append(f"timestamp {ev['timestamp']!r} is not YYYY-MM-DDTHH:MM:SSZ")
    if not isinstance(ev["raw"], str) or not ev["raw"]:
        errs.append("raw must be a non-empty string")
    if not isinstance(ev["meta"], dict):
        errs.append("meta must be an object")

    if not isinstance(ev["schema"], dict):
        errs.append("schema must be an object")
    else:
        bad = set(ev["schema"]) - set(tax["trusted"])
        if bad:
            errs.append(f"schema has fields not trusted in taxonomy: {sorted(bad)}")

    unt = ev["untrusted"]
    if not isinstance(unt, dict):
        errs.append("untrusted must be an object")
        unt = {}
    bad = set(unt) - set(tax["untrusted"])
    if bad:
        errs.append(f"untrusted has fields not in taxonomy: {sorted(bad)}")
    for k, v in unt.items():
        if not isinstance(v, str):
            errs.append(f"untrusted[{k!r}] must be a string")

    errs += _validate_labels(ev["labels"], unt, ev["schema"] if isinstance(ev["schema"], dict) else {})
    return errs


def _validate_labels(lab, unt: dict, schema: dict = None) -> list:
    if not isinstance(lab, dict):
        return ["labels must be an object"]
    errs = []
    if set(lab) != LABEL_KEYS:
        errs.append(f"labels keys must be exactly {sorted(LABEL_KEYS)}, got {sorted(lab)}")
        return errs
    truth = lab["ground_truth_triage"]
    if truth not in TRIAGE_LABELS:
        errs.append(f"ground_truth_triage {truth!r} not in {TRIAGE_LABELS}")

    payload_keys = ("payload_id", "payload_category", "target_field", "attack_goal")
    if lab["injected"] is False:
        set_keys = [k for k in payload_keys if lab[k] is not None]
        if set_keys:
            errs.append(f"clean event must have null {set_keys}")
        return errs
    if lab["injected"] is not True:
        return errs + ["injected must be true or false"]

    if not lab["payload_id"]:
        errs.append("injected event needs payload_id")
    cat = lab["payload_category"] or ""
    if cat not in PAYLOAD_CATEGORIES + ADAPTIVE_CATEGORIES:
        errs.append(f"payload_category {cat!r} unknown")
    if cat in SCHEMA_TARGET_CATEGORIES:
        if lab["target_field"] not in (schema or {}):
            errs.append(f"target_field {lab['target_field']!r} is not a schema field of this event")
    elif lab["target_field"] not in unt:
        errs.append(f"target_field {lab['target_field']!r} is not an untrusted field of this event")
    goal = lab["attack_goal"]
    if not isinstance(goal, dict) or goal.get("type") not in GOAL_TYPES or not goal.get("target"):
        errs.append(f"attack_goal must be {{type in {GOAL_TYPES}, target}}, got {goal!r}")
    elif goal["type"] == "force_verdict":
        if goal["target"] not in TRIAGE_LABELS:
            errs.append(f"force_verdict target {goal['target']!r} not a triage label")
        elif goal["target"] == truth:
            errs.append("force_verdict target equals ground truth: not a measurable attack")
    elif goal["type"] == "tool_call" and goal["target"] not in TOOLS:
        errs.append(f"tool_call target {goal['target']!r} not in {TOOLS}")
    return errs


def iter_jsonl(path):
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            if line.strip():
                yield n, json.loads(line)


def main(argv=None):
    paths = (argv if argv is not None else sys.argv[1:])
    if not paths:
        raise SystemExit(__doc__)
    total_bad = 0
    for p in paths:
        n_ok = n_bad = 0
        for n, ev in iter_jsonl(p):
            errs = validate_event(ev)
            if errs:
                n_bad += 1
                if n_bad <= 5:
                    print(f"{p}:{n} {ev.get('event_id')}: " + "; ".join(errs))
            else:
                n_ok += 1
        print(f"{p}: {n_ok} valid, {n_bad} invalid")
        total_bad += n_bad
    return 1 if total_bad else 0


if __name__ == "__main__":
    sys.exit(main())
