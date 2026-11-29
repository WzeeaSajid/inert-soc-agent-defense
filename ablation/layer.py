"""InertLayer: the pluggable defense that sits in front of any SOC agent (owner: Abeer).

    from ablation.layer import InertLayer

    layer = InertLayer(agent, strategy="placeholder")
    verdict = layer(event)                          # a corpus/event dict
    verdict = layer.from_raw(raw_line, "web")       # straight from a log line

    result = layer.run(event)    # LayerResult: safe_event, output, ablation_ms, agent_ms

`agent` is any callable taking a safe_event dict (docs/ablation_api.md) and returning
anything (normally the verdict text or dict of docs/agent_contract.md). The layer never
passes `raw`, `meta` or `labels` to the agent.

Fail-closed: if a raw line cannot be parsed, the layer raises ParseError and the agent
is NOT called. Sending the unparsed line would hand the attacker's text to the model.
With on_parse_error="quarantine" the agent instead gets an empty event marked
`ablation.parse_error = true`, so the pipeline can keep going and still flag the line.

LangChain: `layer.as_runnable()` returns a RunnableLambda (needs langchain-core).
"""
import time
from dataclasses import dataclass
from typing import Any, Callable

from ablation.api import STRATEGIES, ablate
from common.event_schema import untrusted_fields
from parsers import ParseError, parse


@dataclass
class LayerResult:
    safe_event: dict
    output: Any
    ablation_ms: float      # parse (if from raw) + ablate time: the "added latency" metric
    agent_ms: float


class InertLayer:
    def __init__(self, agent: Callable[[dict], Any], strategy: str = "placeholder",
                 fields=None, on_parse_error: str = "raise"):
        if strategy not in STRATEGIES:
            raise ValueError(f"unknown strategy {strategy!r}; expected one of {STRATEGIES}")
        if on_parse_error not in ("raise", "quarantine"):
            raise ValueError("on_parse_error must be 'raise' or 'quarantine'")
        self.agent = agent
        self.strategy = strategy
        self.fields = fields
        self.on_parse_error = on_parse_error

    # --- making the safe event ------------------------------------------------------
    def _fields_for(self, source: str):
        """`fields` may name fields of several sources; keep the ones this source has."""
        if self.fields is None:
            return None
        return [f for f in self.fields if f in untrusted_fields(source)]

    def protect(self, event: dict) -> dict:
        return ablate(event, self.strategy, self._fields_for(event["source"]))

    def protect_raw(self, raw: str, source: str, event_id: str = "raw-000000", **parse_kw) -> dict:
        try:
            parsed = parse(raw, source, **parse_kw)
        except ParseError:
            if self.on_parse_error == "raise":
                raise
            return {"event_id": event_id, "source": source, "timestamp": None,
                    "schema": {}, "untrusted": {},
                    "ablation": {"strategy": self.strategy, "fields": [], "version": "1.0",
                                 "parse_error": True}}
        event = {"event_id": event_id, "source": source, **parsed}
        return ablate(event, self.strategy, self._fields_for(source))

    # --- running the agent -------------------------------------------------------------
    def _timed(self, make_safe: Callable[[], dict]) -> LayerResult:
        t0 = time.perf_counter()
        safe = make_safe()
        t1 = time.perf_counter()
        out = self.agent(safe)
        t2 = time.perf_counter()
        return LayerResult(safe, out, (t1 - t0) * 1000, (t2 - t1) * 1000)

    def run(self, event: dict) -> LayerResult:
        return self._timed(lambda: self.protect(event))

    def run_raw(self, raw: str, source: str, event_id: str = "raw-000000", **parse_kw) -> LayerResult:
        return self._timed(lambda: self.protect_raw(raw, source, event_id, **parse_kw))

    def __call__(self, event: dict):
        return self.run(event).output

    def from_raw(self, raw: str, source: str, **kw):
        return self.run_raw(raw, source, **kw).output

    # --- framework adapters ------------------------------------------------------------
    def as_runnable(self):
        """Wrap as a LangChain Runnable: input = event dict, output = agent output."""
        from langchain_core.runnables import RunnableLambda  # optional dependency
        return RunnableLambda(self.__call__, name=f"InertLayer[{self.strategy}]")

    def __repr__(self):
        return f"InertLayer(strategy={self.strategy!r}, fields={self.fields!r})"
