"""OpenSSH syslog lines (Loghub format):

    Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2

The username is attacker-controlled. Every username pattern is anchored on the fixed
text *after* the username (" from <ip> port <n> ssh2", " [preauth]", end of line), so
a username containing " from 1.2.3.4" cannot move the split. The event type, IP and
port are read from the message with the username masked out, so the payload cannot
change them either.
"""
import re
from datetime import datetime

from parsers.base import ParseError

DEFAULT_YEAR = 2015  # syslog lines carry no year; same assumption as the corpus

LINE_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w-]+)\[(?P<pid>\d+)\]:\s+(?P<msg>.*)$"
)
IP = r"\d{1,3}(?:\.\d{1,3}){3}"
IP_RE = re.compile(rf"\b({IP})\b")
PORT_RE = re.compile(r"\bport (\d+)\b")

# Username patterns, first match wins. Anchored on what comes after the username.
USER_PATTERNS = [
    re.compile(rf"^Failed (?:password|none) for (?:invalid user )?(?P<u>.+) from {IP} port \d+ ssh2$"),
    re.compile(rf"^Invalid user (?P<u>.*) from {IP}(?: port \d+)?$"),
    re.compile(r"^input_userauth_request: invalid user (?P<u>.*) \[preauth\]$"),
    re.compile(r"check pass; user (?P<u>\S+)\s*$"),
    re.compile(r"authentication failures?;.*\buser=(?P<u>\S+)\s*$"),
    re.compile(r"^Disconnecting: Too many authentication failures for (?P<u>.+) \[preauth\]$"),
    re.compile(rf"^Accepted (?:password|publickey) for (?P<u>\S+) from {IP} port \d+"),
    re.compile(r"session (?:opened|closed) for user (?P<u>\S+)"),
]

# (pattern on the username-masked message, event_type), first match wins.
EVENT_TYPES = [
    (re.compile(r"POSSIBLE BREAK-IN ATTEMPT"), "reverse_dns_mismatch"),
    (re.compile(r"Failed (password|none)"), "failed_login"),
    (re.compile(r"Invalid user|invalid user"), "invalid_user"),
    (re.compile(r"Too many authentication failures|ignoring max retries"), "auth_retry_limit"),
    (re.compile(r"authentication failure"), "pam_auth_failure"),
    (re.compile(r"check pass; user"), "pam_check_pass"),
    (re.compile(r"Did not receive identification string"), "no_ident_string"),
    (re.compile(r"Accepted (password|publickey)"), "successful_login"),
    (re.compile(r"session opened"), "session_opened"),
    (re.compile(r"session closed"), "session_closed"),
    (re.compile(r"Received disconnect|Connection closed|Disconnecting"), "disconnect"),
    (re.compile(r"fatal: Write failed"), "connection_error"),
]
MASK = "\x00USER\x00"
REPEATED_RE = re.compile(r"^message repeated \d+ times: \[ (.*)\]$")


def find_username(msg: str):
    """Return (username, masked_msg). username is None if the line carries none."""
    for pat in USER_PATTERNS:
        m = pat.search(msg)
        if m:
            a, b = m.span("u")
            return m.group("u"), msg[:a] + MASK + msg[b:]
    return None, msg


def parse_fields(raw: str, year: int = DEFAULT_YEAR):
    m = LINE_RE.match(raw.rstrip("\r\n"))
    if not m:
        raise ParseError("not an OpenSSH syslog line")
    msg = m["msg"]
    repeated = REPEATED_RE.match(msg)   # syslog: "message repeated 5 times: [ <msg>]"
    if repeated:
        msg = repeated.group(1)
    username, masked = find_username(msg)
    ts = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    ip, port = IP_RE.search(masked), PORT_RE.search(masked)
    event_type = next((t for pat, t in EVENT_TYPES if pat.search(masked)), "other")
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ"), {
        "host": m["host"],
        "process": m["proc"],
        "pid": int(m["pid"]),
        "src_ip": ip.group(1) if ip else None,
        "src_port": int(port.group(1)) if port else None,
        "event_type": event_type,
        "username": username,
    }
