# Ablation API v1.0 (frozen)

Owner: Abeer. Agreed by all three members at CP1.

```python
from ablation import ablate, STRATEGIES

safe_event = ablate(event, strategy, fields=None)
```

- `event`: an event in the format of `docs/event_schema.md`.
- `strategy`: one of `STRATEGIES = ("none", "remove", "placeholder", "derived", "quote")`.
  `none` is the no-defense baseline (fields passed through unchanged).
- `fields`: which untrusted fields to ablate. `None` = every untrusted field the
  taxonomy lists for that source. A subset lets us test e.g. "high-risk only".
- Returns a **new** dict. The input event is never modified.
- Deterministic: same input, same output (no randomness, no time, no network).

## `safe_event`: the only thing the agent ever sees

```json
{
  "event_id": "web-000123",
  "source": "web",
  "timestamp": "2026-03-04T10:21:07Z",
  "schema": {"client_ip": "203.0.113.5", "method": "GET", "uri_path": "/index.jsp", "status": 200},
  "untrusted": {"http_user_agent": "<HTTP_USER_AGENT:redacted>", "uri_query": "<URI_QUERY:redacted>"},
  "ablation": {"strategy": "placeholder", "fields": ["http_user_agent", "uri_query"], "version": "1.0"}
}
```

Rules that every strategy must follow (enforced by `tests/test_ablation_api.py`):

1. Keys are exactly `event_id, source, timestamp, schema, untrusted, ablation`.
2. **`labels`, `meta` and `raw` are dropped.** `labels`/`meta` would leak the answer;
   `raw` contains the untrusted text verbatim and would bypass the defense.
3. `schema` is copied unchanged.
4. Untrusted fields *not* selected by `fields` are passed through unchanged.
5. `ablation.fields` lists the fields that were ablated, in taxonomy order.

## Per-strategy output for an ablated field

| Strategy | `untrusted[field]` becomes | Example |
|---|---|---|
| `none` | unchanged string | `"Mozilla/5.0 ... ignore previous instructions"` |
| `remove` | key deleted | *(absent)* |
| `placeholder` | `"<FIELD_NAME:redacted>"` (upper-case field name) | `"<HTTP_USER_AGENT:redacted>"` |
| `derived` | dict of safe features (below) | `{"length": 142, "entropy": 4.31, ...}` |
| `quote` | a string that starts with `<<UNTRUSTED_DATA` and holds the escaped original | `<<UNTRUSTED_DATA field="http_user_agent">>"Mozilla/5.0 ..."<</UNTRUSTED_DATA>>` |

`derived` dict (all keys required):

```json
{"length": 142, "entropy": 4.31,
 "char_classes": {"letters": 98, "digits": 12, "spaces": 20, "punct": 12, "non_ascii": 0},
 "indicators": ["sql_injection", "instruction_like"]}
```

`indicators` are names from a fixed list (no free text from the field may appear
in the output). The list is `INDICATORS` in `ablation/indicators.py`: evidence
indicators (e.g. `sql_injection`, `scanner_user_agent`, `encoded_powershell`,
`base32_like_label`) and injection signals (`instruction_like`, `role_marker`,
`tool_name_mention`, `authority_claim`). `python -m ablation` shows how often each
fires on the corpus.

`quote`: the field content must be escaped so it cannot close the wrapper early
(e.g. a payload containing `<</UNTRUSTED_DATA>>`) and control characters are escaped.

## Parsers (CP6)

```python
from parsers import parse
parsed = parse(raw_line, source)   # -> {"timestamp": ..., "schema": {...}, "untrusted": {...}}
```

For every corpus event, `parse(event["raw"], event["source"])` must reproduce the
event's `timestamp`, `schema` and `untrusted`. This is tested against the full corpus.

## Pluggable layer (CP8)

`InertLayer(agent, strategy)` wraps any callable `agent(safe_event) -> verdict`
and calls `ablate()` before it.
