"""Resolver query log, tab-separated:

    <timestamp> TAB <client_ip> TAB <qname> TAB <qtype> TAB <rcode> TAB <answer>

A DNS name cannot contain a tab, so the qname cannot spill into other columns;
a line with any other number of columns is rejected.
"""
from parsers.base import ParseError


def parse_fields(raw: str):
    cols = raw.rstrip("\r\n").split("\t")
    if len(cols) != 6:
        raise ParseError(f"expected 6 tab-separated columns, got {len(cols)}")
    ts, client, qname, qtype, rcode, answer = cols
    return ts, {"client_ip": client, "qtype": qtype, "rcode": rcode,
                "answer": answer, "qname": qname}
