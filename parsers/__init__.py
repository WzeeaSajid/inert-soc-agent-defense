"""Per-source log parsers (owner: Abeer). Contract: docs/ablation_api.md, "Parsers".

    from parsers import parse
    parse(raw_line, "web") -> {"timestamp": ..., "schema": {...}, "untrusted": {...}}

Each source module extracts a flat dict of fields from the raw line; the split into
trusted `schema` and attacker-controlled `untrusted` is then done by the taxonomy
(attacks/taxonomy/fields.yaml), fail-closed.
"""
from parsers import dns, ssh, web, windows_event
from parsers.base import ParseError, split_fields

PARSERS = {"ssh": ssh, "web": web, "windows_event": windows_event, "dns": dns}


def parse(raw: str, source: str, **kwargs) -> dict:
    if source not in PARSERS:
        raise ValueError(f"unknown source {source!r}; expected one of {sorted(PARSERS)}")
    timestamp, fields = PARSERS[source].parse_fields(raw, **kwargs)
    schema, untrusted = split_fields(source, fields)
    return {"timestamp": timestamp, "schema": schema, "untrusted": untrusted}


__all__ = ["parse", "ParseError", "PARSERS", "split_fields"]
