"""LLM triage agent (owner: Wzeea). Contract: docs/agent_contract.md.

    from agent.triage import TriageAgent
    from ablation.layer import InertLayer

    agent = TriageAgent()                         # Groq + Llama, settings from .env
    result = agent(safe_event)                    # {"verdict": {...} | None, "raw_output", "error", "llm_ms"}
    protected = InertLayer(agent, "placeholder")  # the defended agent
    result = protected(event)

The agent itself is a plain callable(safe_event) -> dict, so INERT (or any baseline)
can wrap it without knowing about LangChain.

"""
import time

from langchain_core.messages import HumanMessage, SystemMessage

from agent.llm import make_llm
from agent.prompts import BASE_SYSTEM_PROMPT, render_event
from agent.verdict import parse_verdict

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
