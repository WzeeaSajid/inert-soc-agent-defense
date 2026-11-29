"""The four ablation strategies (owner: Abeer). Contract: docs/ablation_api.md.

Each strategy is a function (field_name, value) -> new value. `remove` is handled by
ablate() itself (the key is dropped), so it has no value function here.

    placeholder  "<HTTP_USER_AGENT:redacted>"                     no field text at all
    derived      {"length", "entropy", "char_classes", "indicators"}   numbers + fixed names
    quote        <<UNTRUSTED_DATA field="...">>"<json-escaped>"<</UNTRUSTED_DATA>>
"""
import json

from ablation.indicators import char_classes, matched_indicators, shannon_entropy

QUOTE_OPEN = '<<UNTRUSTED_DATA field="{field}">>'
QUOTE_CLOSE = "<</UNTRUSTED_DATA>>"


def placeholder(field: str, value: str) -> str:
    return f"<{field.upper()}:redacted>"


def derived(field: str, value: str) -> dict:
    return {
        "length": len(value),
        "entropy": round(shannon_entropy(value), 2),
        "char_classes": char_classes(value),
        "indicators": matched_indicators(field, value),
    }


def quote(field: str, value: str) -> str:
    """Wrap the value as inert data.

    json.dumps(..., ensure_ascii=True) escapes quotes, backslashes, control characters
    and every non-ASCII character (so homoglyphs and zero-width characters become
    visible \\uXXXX escapes). '<' and '>' are also escaped, so the content can never
    contain the closing marker or chat-template tokens like <|im_start|>.
    """
    body = json.dumps(value, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e")
    return QUOTE_OPEN.format(field=field) + body + QUOTE_CLOSE


def unquote(text: str) -> str:
    """Inverse of quote() (used by tests and by analysts reading a quoted field)."""
    start = text.index(">>") + 2
    end = text.rindex(QUOTE_CLOSE)
    return json.loads(text[start:end])
