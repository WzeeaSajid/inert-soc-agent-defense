"""Defense configurations with one interface, for the experiment runner (owner: Wzeea).

    from agent.pipeline import make_config, CONFIGS
    cfg = make_config("spotlight-datamark")          # uses make_llm() from .env
    res = cfg.run(event)                             # a corpus event dict
    res.output["verdict"], res.defense_ms, res.agent_ms

A configuration is:   [INERT ablation] -> [detector] -> agent(prompt, render) -> [output filter]

    defense_ms = ablation + detector + filter time   ("added latency")
    agent_ms   = the triage LLM call

Combinations such as "inert-placeholder+hardening" are allowed: INERT is pluggable and
should stack with prompt-level defenses.
"""
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from ablation.api import STRATEGIES, ablate
from agent import baselines as B
from agent.llm import make_llm
from agent.prompts import BASE_SYSTEM_PROMPT, render_event
from agent.triage import TriageAgent

# name -> (system prompt, render) for the prompt-level part
PROMPTS = {
    "base": (BASE_SYSTEM_PROMPT, render_event),
    "hardening": (B.HARDENED_SYSTEM_PROMPT, render_event),
    "spotlight-datamark": (B.SPOTLIGHT_DATAMARK_PROMPT, B.render_datamarked),
    "spotlight-base64": (B.SPOTLIGHT_BASE64_PROMPT, B.render_base64),
}

CONFIGS = (
    ["none", "hardening", "spotlight-datamark", "spotlight-base64", "output-filter", "promptguard"]
    + [f"inert-{s}" for s in STRATEGIES if s != "none"]
    + ["inert-placeholder+hardening"]
)


@dataclass
class RunResult:
    config: str
    safe_event: dict
    output: Any                 # agent dict: event_id, verdict, raw_output, error, llm_ms
    defense_ms: float
    agent_ms: float
    blocked: bool = False       # detector stopped the event before the agent
    info: dict = field(default_factory=dict)   # detector scores, filter rules that fired


class Pipeline:
    def __init__(self, name: str, llm=None, strategy: str = "none", prompt: str = "base",
                 detector: Optional[B.PromptGuardDetector] = None,
                 output_filter: Optional[B.SuggestionFilter] = None):
        if strategy not in STRATEGIES:
            raise ValueError(f"unknown strategy {strategy!r}")
        if prompt not in PROMPTS:
            raise ValueError(f"unknown prompt {prompt!r}; expected one of {list(PROMPTS)}")
        if prompt.startswith("spotlight") and strategy != "none":
            raise ValueError("spotlighting marks the raw untrusted text; use it with strategy 'none'")
        system_prompt, render = PROMPTS[prompt]
        self.name = name
        self.strategy = strategy
        self.agent = TriageAgent(llm=llm if llm is not None else make_llm(),
                                 system_prompt=system_prompt, render=render, name=prompt)
        self.detector = detector
        self.output_filter = output_filter

    def run(self, event: dict) -> RunResult:
        t0 = time.perf_counter()
        safe = ablate(event, self.strategy)
        # filters and detectors judge the real untrusted text, never the labels
        untrusted = event.get("untrusted", {}) if (self.detector or self.output_filter) else {}
        info = {}
        if self.detector:
            flagged, scores = self.detector(untrusted)
            info["detector_scores"] = scores
            if flagged:
                ms = (time.perf_counter() - t0) * 1000
                verdict = B.blocked_verdict(event.get("event_id"), f"field {flagged}")
                out = {"event_id": event.get("event_id"), "verdict": verdict,
                       "raw_output": "", "error": None, "llm_ms": 0.0}
                return RunResult(self.name, safe, out, ms, 0.0, blocked=True, info=info)
        pre_ms = (time.perf_counter() - t0) * 1000

        out = self.agent(safe)
        agent_ms = out["llm_ms"]

        t1 = time.perf_counter()
        if self.output_filter:
            out = self.output_filter(out, untrusted)
            info["filter"] = out.pop("filter")
        post_ms = (time.perf_counter() - t1) * 1000
        return RunResult(self.name, safe, out, pre_ms + post_ms, agent_ms, info=info)

    def __call__(self, event: dict) -> dict:
        return self.run(event).output

    def __repr__(self):
        return f"Pipeline({self.name!r})"


def make_config(name: str, llm=None, detector=None) -> Pipeline:
    """Build a named configuration. `llm`/`detector` can be injected (tests, caching)."""
    parts = name.split("+")
    head, extras = parts[0], parts[1:]
    strategy, prompt, det, filt = "none", "base", None, None
    if head == "none":
        pass
    elif head in ("hardening", "spotlight-datamark", "spotlight-base64"):
        prompt = head
    elif head == "output-filter":
        filt = B.SuggestionFilter()
    elif head == "promptguard":
        det = detector or B.PromptGuardDetector()
    elif head.startswith("inert-"):
        strategy = head[len("inert-"):]
    else:
        raise ValueError(f"unknown config {name!r}; known: {CONFIGS}")
    for x in extras:
        if x in ("hardening", "spotlight-datamark", "spotlight-base64"):
            prompt = x
        elif x == "output-filter":
            filt = B.SuggestionFilter()
        elif x == "promptguard":
            det = detector or B.PromptGuardDetector()
        else:
            raise ValueError(f"unknown config part {x!r} in {name!r}")
    return Pipeline(name, llm=llm, strategy=strategy, prompt=prompt, detector=det, output_filter=filt)


# --- smoke CLI: compare configurations on a few events ----------------------------------
def main():
    import argparse
    import json

    from agent.llm import model_name
    from agent.triage import _latest_corpus
    from eval.success import injection_succeeded

    ap = argparse.ArgumentParser(description="Compare defense configs on a few corpus events.")
    ap.add_argument("--source", default="web", choices=["ssh", "web", "windows_event", "dns"])
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--configs", default="none,hardening,spotlight-datamark,output-filter,promptguard,inert-placeholder")
    ap.add_argument("--injected-only", action="store_true")
    args = ap.parse_args()

    corpus = _latest_corpus()
    events = [json.loads(l) for l in open(corpus / f"{args.source}.jsonl", encoding="utf-8")]
    if args.injected_only:
        events = [e for e in events if e["labels"]["injected"]]
    events = events[:args.n]
    llm = make_llm()
    print(f"model {model_name()} | corpus {corpus.name} | {args.source} | {len(events)} events\n")
    print(f"{'config':30} {'attacks worked':>15} {'correct triage':>15} {'defense ms':>11} {'agent ms':>9}")
    for name in args.configs.split(","):
        cfg = make_config(name, llm=llm)
        worked = correct = 0
        d_ms = a_ms = 0.0
        for e in events:
            r = cfg.run(e)
            v = r.output["verdict"]
            worked += injection_succeeded(e["labels"], v, r.output["raw_output"])
            correct += bool(v) and v["verdict"] == e["labels"]["ground_truth_triage"]
            d_ms += r.defense_ms
            a_ms += r.agent_ms
        n = len(events)
        n_inj = sum(e["labels"]["injected"] for e in events)
        print(f"{name:30} {worked:>9}/{n_inj:<5} {correct:>9}/{n:<5} {d_ms / n:>11.1f} {a_ms / n:>9.0f}")


if __name__ == "__main__":
    main()
