"""Shared parser pieces: the error type and the taxonomy-driven trusted/untrusted split."""
from common.event_schema import load_taxonomy


class ParseError(ValueError):
    """The raw line does not match the expected format for its source."""


def split_fields(source: str, fields: dict) -> tuple:
    """Split a flat {field: value} dict into (schema, untrusted) using the taxonomy.

    Fail-closed: a field the taxonomy does not list as trusted is treated as untrusted,
    so a parser bug or a new field can never leak attacker text into `schema`.
    Fields whose value is None are left out (e.g. no username on this SSH line).
    """
    trusted = set(load_taxonomy()[source]["trusted"])
    schema, untrusted = {}, {}
    for name, value in fields.items():
        if name in trusted:
            schema[name] = value
        elif value is not None:
            untrusted[name] = value if isinstance(value, str) else str(value)
    return schema, untrusted
