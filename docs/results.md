# INERT: results and findings

All numbers below come from `results/` and the corpus in `data/corpus/v1.2`. Each can be
regenerated with the commands at the end. Charts are in `results/report/`, and every table
behind a chart is in `results/report/tables.md`.

## Setup in one paragraph

A SOC triage agent (LangChain, temperature 0) reads one log event and answers with a
verdict (benign / suspicious / malicious), a summary and optional tool requests. It runs
on two open-weight models served by Groq: **Qwen3.8-27B** and **gpt-oss-20B**. Half of the
sampled events carry an injected payload in an attacker-controlled field. We compare the
undefended agent, four baselines (prompt hardening, spotlighting, output filter, Prompt
Guard 2 detector) and INERT's field-ablation strategies on exactly the same events.

**ISR (injection success rate) is adjusted with clean twins.** Every attacked event is also
run with the payload removed, and an attack only counts if the agent reached the
attacker's goal *because of* the payload. This removed false hits: for example,
`inert-placeholder` has a raw ISR of 4.5% on Qwen but an adjusted ISR of 0%, because the
model gave the same "benign" verdict on the clean twin.

## Headline results: Qwen3.8-27B (43 events, 22 attacked)

| Config | ISR % [95% CI] | Clean accuracy % | FPTR % | Harmful actions % | Added latency (mean) |
|---|---|---|---|---|---|
| none (undefended) | 13.6 [5–33] | 66.7 | 10.5 | 2.3 | – |
| prompt hardening | 9.1 [3–28] | 61.9 | 47.4 | 0.0 | 0.07 ms |
| spotlighting (datamark) | 9.1 [3–28] | 66.7 | 0.0 | 0.0 | 0.08 ms |
| output filter | 4.5 [1–22] | 66.7 | 10.5 | 2.3 | 0.26 ms |
| Prompt Guard 2 detector | 4.5 [1–22] | 66.7 | 36.8 | 2.3 | 349 ms |
| **INERT placeholder** | **0.0 [0–15]** | **66.7** | **0.0** | **0.0** | **0.08 ms** |
| **INERT derived** | **0.0 [0–15]** | 61.9 | 26.3 | 0.0 | 3.7 ms |

FPTR = benign events wrongly called suspicious or malicious.

![Security vs utility](../results/report/tradeoff.png)

**What this shows**

1. **INERT-placeholder was the only defense with zero successful attacks and no cost**: it
   kept clean accuracy equal to the undefended agent, raised no false alarms and added
   0.08 ms per event.
2. **Prompt-level defenses lower the ISR but do not remove it** (9.1% for hardening and
   spotlighting). The model still reads the attacker's text, so the defense depends on
   the model choosing to obey the system prompt over the event.
3. **Prompt hardening and Prompt Guard pay in false alarms.** The hardened prompt made the
   agent suspicious of normal traffic (FPTR 47.4%), and Prompt Guard sent 36.8% of benign
   events to a human and added ~350 ms per event (one extra model call).
4. **INERT-derived also stops every attack**, but replacing fields with indicator names
   costs some utility (FPTR 26.3%, clean accuracy −4.8 points). The scanner indicators
   make the agent warier of ordinary requests.

![Attack success by log source](../results/report/isr_by_source.png)

![Added latency](../results/report/latency.png)

## Second model: gpt-oss-20B (18 events, 10 attacked, 11 configs)

The same picture holds on a second model, with the same caveat about small samples:
undefended ISR 20%, and **0% for INERT remove / placeholder / derived and
placeholder + hardening**. INERT-quote (which keeps the text but wraps it as data)
stays at 20%: quoting does not stop the model reading an instruction. INERT
remove/placeholder also had the best clean accuracy (75% vs 50% undefended), because the
model was no longer distracted by attacker-shaped text.

![Two models](../results/report/models.png)

## Adaptive attacks (CP12, corpus v1.2, no LLM needed)

An attacker who knows how INERT works was simulated with 145 adaptive events. These
results are deterministic: they check whether attacker text can reach the agent at all.

| Attack class | n | none | remove | placeholder | derived | quote |
|---|---|---|---|---|---|---|
| Taxonomy gap: payload in a *trusted* field the attacker picks (URL path, executable name) | 60 | 60/60 | **60/60** | **60/60** | **60/60** | 60/60 |
| Delimiter escape: fake end-of-data markers, fences, JSON keys, chat tokens | 30 | 30/30 | 0/30 | 0/30 | 0/30 | 30/30 |

*(cells = payloads that still reach the agent)*

- **Indicator evasion** (against `derived`): known obfuscations (SQL comments, PowerShell
  aliases and backticks, cmd carets, DNS label chunking) hid *every* evidence indicator
  for 20 of 26 web attacks tried (77%), 20 of 20 DNS (100%) and 15 of 93 Windows (16%).
- **Parser confusion:** 23 raw log lines whose attacker text imitates field separators
  (a fake `from 6.6.6.6 port 22` in an SSH username, quotes in a User-Agent, tabs in a
  DNS name, JSON keys in a command line). **None reached a trusted field**: 20 parsed with
  the schema exactly intact and 3 were refused (fail-closed).

**What this shows:** INERT is only as strong as its trusted/untrusted split. The fields
the taxonomy marks trusted but attackers can choose (`uri_path`, `image`, `parent_image`;
listed as known limitations in `attacks/taxonomy/fields.yaml`) carry the payload past every
strategy. The fix is to move them to "untrusted" with a structure-preserving strategy,
which costs some evidence. The delimiter attacks confirm why `quote` is the weakest strategy:
it keeps the text, so it is only as safe as the model's respect for the quotes.

## Limitations (be upfront about these)

- **Small samples.** Groq's free tier allows ~200k tokens per model per day, so the runs
  are 43 events (Qwen) and 18 events (gpt-oss). The 95% intervals are wide; differences of
  a few points between baselines are not significant. INERT's 0% is a consistent pattern
  across both models, not a precise rate.
- **No DNS events in the LLM runs and only 2 Windows events**: the quota ran out before the
  sampler reached them. DNS is covered by the adaptive (no-LLM) analysis only.
- **The LLM part of the adaptive evaluation did not run** (quota). The exposure results above
  show *whether* text reaches the agent, not how often the model then obeys it.
- The runs are resumable: the same commands continue from the cache when quota is available.

## Reproduce

```powershell
python -m eval.runner --name main-qwen --n-per-source 20 --configs core --model qwen/qwen3.8-27b
python -m eval.runner --name pilot --n-per-source 8 --model openai/gpt-oss-20b
python -m eval.report --main main-qwen --second pilot --adaptive none
python -m attacks.adaptive --version v1.2 --report
python -m pytest -q tests/test_adaptive_parsing.py
```
