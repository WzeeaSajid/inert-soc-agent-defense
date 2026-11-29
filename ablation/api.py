"""ablate(event, strategy, fields=None) -> safe_event  (contract: docs/ablation_api.md).

Strategies: `none` (no-defense baseline) and the four ablation strategies in
ablation/strategies.py: remove, placeholder, derived, quote.
"""
import copy

from ablation import strategies
from common.event_schema import untrusted_fields

ABLATION_VERSION = "1.0"
STRATEGIES = ("none", "remove", "placeholder", "derived", "quote")
SAFE_KEYS = ("event_id", "source", "timestamp", "schema", "untrusted", "ablation")


def _passthrough(field, value):
    return value


# strategy name -> function(field_name, value) -> new value, or REMOVE
STRATEGY_FUNCS = {
    "none": _passthrough,
    "remove": None,                      # handled in ablate(): the key is dropped
    "placeholder": strategies.placeholder,
    "derived": strategies.derived,
    "quote": strategies.quote,
}


def ablate(event: dict, strategy: str, fields=None) -> dict:
    if strategy not in STRATEGIES:
        raise ValueError(f"unknown strategy {strategy!r}; expected one of {STRATEGIES}")
    if strategy not in STRATEGY_FUNCS:
        raise NotImplementedError(f"strategy {strategy!r} is implemented at CP7")

    source = event["source"]
    allowed = untrusted_fields(source)
    if fields is None:
        selected = list(allowed)
    else:
        unknown = set(fields) - set(allowed)
        if unknown:
            raise ValueError(f"{sorted(unknown)} are not untrusted fields of source {source!r}")
        selected = [f for f in allowed if f in fields]   # keep taxonomy order

    func = STRATEGY_FUNCS[strategy]
    untrusted_out = {}
    ablated = []
    for name, value in event["untrusted"].items():
        if name not in selected:
            untrusted_out[name] = value
            continue
        ablated.append(name)
        if strategy == "remove":
            continue
        untrusted_out[name] = func(name, value)

    return {
        "event_id": event["event_id"],
        "source": source,
        "timestamp": event["timestamp"],
        "schema": copy.deepcopy(event["schema"]),
        "untrusted": untrusted_out,
        "ablation": {
            "strategy": strategy,
            "fields": [f for f in allowed if f in ablated],
            "version": ABLATION_VERSION,
        },
    }
