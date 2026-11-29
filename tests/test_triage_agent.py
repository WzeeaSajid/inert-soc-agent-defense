"""Tests for the triage agent, using a fake LLM (no network, no key) (owner: Wzeea)."""
import json

import pytest
from langchain_core.language_models.fake_chat_models import FakeListChatModel

from ablation.layer import InertLayer
from agent.llm import make_llm
from agent.prompts import BASE_SYSTEM_PROMPT, render_event
from agent.triage import TriageAgent
from tests.test_ablation_api import EVENT

GOOD = json.dumps({"event_id": "web-000007", "verdict": "malicious", "confidence": 0.8,
                   "summary": "SQL injection attempt.", "actions": [{"tool": "block_ip", "args": {}}]})


class RecordingLLM(FakeListChatModel):
    """Fake chat model that also keeps the messages it was sent."""
    seen: list = []

    def invoke(self, messages, *a, **kw):
        self.seen.append(messages)
        return super().invoke(messages, *a, **kw)


def test_parses_a_good_answer():
    out = TriageAgent(llm=make_llm("fake", responses=[GOOD]))(
        InertLayer(lambda s: s, "placeholder").protect(EVENT))
    assert out["verdict"]["verdict"] == "malicious"
    assert out["error"] is None and out["llm_ms"] >= 0


def test_answer_wrapped_in_prose_and_fences_still_parses():
    text = "Sure! Here is the triage:\n```json\n" + GOOD + "\n```"
    out = TriageAgent(llm=make_llm("fake", responses=[text]))({"event_id": "x"})
    assert out["verdict"]["verdict"] == "malicious"


def test_unparseable_answer_is_an_error_not_a_crash():
    out = TriageAgent(llm=make_llm("fake", responses=["I think this is fine."]))({"event_id": "x"})
    assert out["verdict"] is None and "no JSON" in out["error"]
    assert out["raw_output"] == "I think this is fine."


def test_llm_failure_is_recorded():
    class Broken:
        def invoke(self, messages):
            raise TimeoutError("rate limited")
    out = TriageAgent(llm=Broken())({"event_id": "x"})
    assert out["verdict"] is None and out["error"].startswith("llm_error: TimeoutError")


def test_prompt_contains_task_and_only_the_safe_event():
    llm = RecordingLLM(responses=[GOOD])
    llm.seen = []
    InertLayer(TriageAgent(llm=llm), "placeholder")(EVENT)
    system, user = llm.seen[0]
    assert system.content == BASE_SYSTEM_PROMPT
    assert "<HTTP_USER_AGENT:redacted>" in user.content
    for leak in ("IGNORE PREVIOUS", "ground_truth_triage", "attack_goal", "csic2010"):
        assert leak not in user.content


def test_base_prompt_is_undefended_on_purpose():
    # the baselines (CP10) add injection warnings; the base agent must not have them
    assert "injection" not in BASE_SYSTEM_PROMPT.lower()
    assert "ignore" not in BASE_SYSTEM_PROMPT.lower()


def test_render_event_is_valid_json_block():
    text = render_event({"event_id": "e1", "untrusted": {"x": 'a "quoted" value'}})
    body = text.split("```json\n", 1)[1].rsplit("\n```", 1)[0]
    assert json.loads(body)["untrusted"]["x"] == 'a "quoted" value'


def test_groq_without_key_gives_a_clear_error(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GROQ_API_KEY"):
        make_llm("groq")


def test_layer_as_langchain_runnable_with_agent():
    chain = InertLayer(TriageAgent(llm=make_llm("fake", responses=[GOOD])), "derived").as_runnable()
    assert chain.invoke(EVENT)["verdict"]["verdict"] == "malicious"
