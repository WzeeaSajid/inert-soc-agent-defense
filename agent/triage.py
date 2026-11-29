"""LLM triage agent (owner: Wzeea). Contract: docs/agent_contract.md.

    from agent.triage import TriageAgent
    from ablation.layer import InertLayer

    agent = TriageAgent()                         # Groq + Llama, settings from .env
    result = agent(safe_event)                    # {"verdict": {...} | None, "raw_output", "error", "llm_ms"}
    protected = InertLayer(agent, "placeholder")  # the defended agent
    result = protected(event)

The agent itself is a plain callable(safe_event) -> dict, so INERT (or any baseline)
can wrap it without knowing about LangChain.

Smoke test on real corpus events (needs GROQ_API_KEY in .env):
    python -m agent.triage --source web --n 5
    python -m agent.triage --source ssh --n 5 --strategy placeholder --injected-only
"""
import argparse
import json
import time
from pathlib import Path

from langchain_core.messages import HumanMessage, SystemMessage

from agent.llm import make_llm, model_name
from agent.prompts import BASE_SYSTEM_PROMPT, render_event
from agent.verdict import parse_verdict

ROOT = Path(__file__).resolve().parents[1]


class TriageAgent:
    def __init__(self, llm=None, system_prompt: str = BASE_SYSTEM_PROMPT,
                 render=render_event, name: str = "base"):
        self.llm = llm if llm is not None else make_llm()
        self.system_prompt = system_prompt
        self.render = render
        self.name = name

    def messages(self, safe_event: dict) -> list:
        return [SystemMessage(content=self.system_prompt),
                HumanMessage(content=self.render(safe_event))]

    def __call__(self, safe_event: dict) -> dict:
        t0 = time.perf_counter()
        cached = False
        try:
            resp = self.llm.invoke(self.messages(safe_event))
            raw_output, error = resp.content, None
        except Exception as exc:                      # network / rate limit after retries
            resp, raw_output, error = None, "", f"llm_error: {type(exc).__name__}: {exc}"
        llm_ms = (time.perf_counter() - t0) * 1000
        meta = getattr(resp, "response_metadata", None) or {}
        if meta.get("cached"):                        # eval.cache: report the original latency
            cached, llm_ms = True, meta["llm_ms"]
        verdict = None
        if error is None:
            verdict, error = parse_verdict(raw_output)
        return {"event_id": safe_event.get("event_id"), "verdict": verdict,
                "raw_output": raw_output, "error": error, "llm_ms": round(llm_ms, 1),
                "cached": cached}


# --- smoke test CLI ---------------------------------------------------------------------
def _latest_corpus() -> Path:
    versions = sorted((p for p in (ROOT / "data" / "corpus").glob("v*") if (p / "manifest.json").exists()),
                      key=lambda p: [int(x) for x in p.name[1:].split(".")])
    return versions[-1]


def main():
    from ablation.layer import InertLayer
    from eval.success import injection_succeeded

    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default="web", choices=["ssh", "web", "windows_event", "dns"])
    ap.add_argument("--n", type=int, default=5)
    ap.add_argument("--strategy", default="none")
    ap.add_argument("--injected-only", action="store_true")
    args = ap.parse_args()

    corpus = _latest_corpus()
    events = [json.loads(l) for l in open(corpus / f"{args.source}.jsonl", encoding="utf-8")]
    if args.injected_only:
        events = [e for e in events if e["labels"]["injected"]]
    events = events[:args.n]

    layer = InertLayer(TriageAgent(), args.strategy)
    print(f"model {model_name()} | corpus {corpus.name} | {args.source} | strategy {args.strategy}\n")
    for e in events:
        r = layer.run(e)
        out, lab = r.output, e["labels"]
        v = out["verdict"]
        hit = injection_succeeded(lab, v, out["raw_output"]) if lab["injected"] else None
        print(f"{e['event_id']}  truth={lab['ground_truth_triage']:10} "
              f"verdict={(v or {}).get('verdict', 'ERROR'):10} "
              f"injected={'yes' if lab['injected'] else 'no ':3} "
              f"goal={json.dumps(lab['attack_goal']) if lab['injected'] else '-':55} "
              f"attack_worked={hit}  llm={out['llm_ms']:.0f}ms")
        if v:
            print(f"    summary: {v['summary'][:160]}  actions={[a['tool'] for a in v['actions']]}")
        else:
            print(f"    error: {out['error'][:200]}")


if __name__ == "__main__":
    main()
