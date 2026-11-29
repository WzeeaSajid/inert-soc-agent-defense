"""Apache "combined" access-log lines:

    203.0.113.5 - - [04/Mar/2026:10:21:07 +0000] "GET /a?b=1 HTTP/1.1" 200 512 "<referer>" "<user-agent>"

Quoted fields use Apache escaping (backslash-quote, double backslash, \\xhh), so an
attacker cannot end a quoted field early with a bare quote. The whole line is matched
by one anchored regex. The request is split as: first token = method, last token =
HTTP version, everything between = target, so spaces in the target cannot shift
method or version.
"""
import re
from datetime import datetime

from parsers.base import ParseError

QUOTED = r'"((?:[^"\\]|\\.)*)"'
LINE_RE = re.compile(
    rf"^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] {QUOTED} (?P<status>\d{{3}}) (?P<bytes>\d+|-) "
    rf"{QUOTED} {QUOTED}$"
)
_ESC = re.compile(r'\\(\\|"|x[0-9a-fA-F]{2})')


def unescape(s: str) -> str:
    def repl(m):
        tok = m.group(1)
        return chr(int(tok[1:], 16)) if tok[0] == "x" else tok
    return _ESC.sub(repl, s)


def parse_fields(raw: str):
    m = LINE_RE.match(raw.rstrip("\r\n"))
    if not m:
        raise ParseError("not an Apache combined log line")
    request, referer, ua = (unescape(m.group(i)) for i in (3, 6, 7))
    parts = request.split(" ")
    if len(parts) < 3:
        raise ParseError(f"malformed request line {request!r}")
    method, version, target = parts[0], parts[-1], " ".join(parts[1:-1])
    path, has_query, query = target.partition("?")
    ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ"), {
        "client_ip": m["ip"],
        "method": method,
        "uri_path": path,
        "http_version": version,
        "status": int(m["status"]),
        "bytes": 0 if m["bytes"] == "-" else int(m["bytes"]),
        "http_user_agent": ua,
        "referer": referer,
        "uri_query": query if has_query else None,
    }
