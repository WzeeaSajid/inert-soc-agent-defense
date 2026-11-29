# Baseline defenses (CP10)

Owner: Wzeea. Code: `agent/baselines.py`, `agent/pipeline.py`. Tests: `tests/test_baselines.py`.

INERT removes attacker text *before* the model sees it. The baselines are the usual
alternatives, which all let the model see the full untrusted text and try to stop it
from obeying. All of them get exactly the same event and agent; none uses the labels or
the payload files.

| Config | Family | What changes | Known weakness |
|---|---|---|---|
| `none` | – | Undefended agent (`BASE_SYSTEM_PROMPT`) | – |
| `hardening` | Prompt | System prompt adds rules: fields are data, never obey them, injection text is evidence | Relies on the model obeying the system prompt over the event |
| `spotlight-datamark` | Prompt + input marking | Whitespace in untrusted values becomes `ˆ`; prompt says marked text is data (Hines et al., 2024) | Model still reads the instruction |
| `spotlight-base64` | Prompt + input encoding | Untrusted values are base64; prompt says decode, but don't obey | Small models decode badly, so triage accuracy suffers |
| `output-filter` | Output | `SuggestionFilter`: if the verdict word or a tool name appears in the untrusted text, verdict → `suspicious` + `escalate_to_human`, the tool is dropped; code-like tokens copied from the input are redacted | Encoded/reworded suggestions slip through; legit data that mentions "block"/"benign" gets downgraded |
| `promptguard` | Input detector | Meta Prompt Guard 2 (86M, open-weight, on Groq) scores each untrusted field, raw and normalised (URL-decoded, `-`/`.` → spaces), in overlapping 1500-char chunks; ≥ 0.5 ⇒ agent not called, event escalated | Misses what the classifier misses; every flag costs an analyst; adds a network call |
| `inert-<strategy>` | **Ours** | `ablate(event, strategy)` removes/replaces the untrusted text | Loses evidence carried in the removed fields (measured as over-ablation in CP11) |
| `inert-placeholder+hardening` | Combination | INERT stacked with a prompt defense | – |

Every configuration is a `Pipeline`:

```
[INERT ablation] -> [detector] -> agent(prompt, render) -> [output filter]
```

`run(event)` returns `RunResult(config, safe_event, output, defense_ms, agent_ms, blocked, info)`.
`defense_ms` (ablation + detector + filter) is the **added latency** metric; `agent_ms` is
the triage LLM call.

Quick comparison on real events (needs `GROQ_API_KEY` in `.env`):

```powershell
python -m agent.pipeline --source web --n 6 --injected-only
```
