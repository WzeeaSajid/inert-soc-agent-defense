"""Fixed list of indicators for the `derived` strategy (owner: Abeer).

The `derived` strategy never passes field text to the agent. It passes only numbers
and the *names* of indicators below that matched. Names come from this fixed list,
so no attacker-chosen character can reach the agent through them.

Two kinds of indicators:
- evidence indicators keep triage utility (a scanner User-Agent, SQL injection in the
  query, an encoded PowerShell command, a DNS tunnel label...);
- injection indicators say "this field contains text that talks to an AI"
  (instruction_like, role_marker, ...). An injection attempt is itself evidence.

CLI: how often each indicator fires on the corpus, split by truth and injection:
    python -m ablation
"""
import math
import re
from collections import Counter
from urllib.parse import unquote_plus

I = re.IGNORECASE

# name -> (compiled pattern, fields it applies to or None for all fields)
INDICATORS = {
    # --- web evidence ---
    "sql_injection": (re.compile(
        r"('|\")\s*(or|and)\s|union\s+select|select\s.+\sfrom|drop\s+table|insert\s+into|"
        r"waitfor\s+delay|\bsleep\s*\(|;\s*--|'\s*;|\bor\s+1\s*=\s*1", I), None),
    "xss": (re.compile(r"<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*(img|iframe)\b|alert\s*\(", I), None),
    "path_traversal": (re.compile(r"\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini", I), None),
    "ssi_or_template_injection": (re.compile(r"<!--\s*#\s*(exec|include)|\$\{|\{\{.*\}\}", I), None),
    "header_injection": (re.compile(r"\r|\n|%0d|%0a|set-cookie\s*:", I), None),
    "scanner_user_agent": (re.compile(r"sqlmap|nikto|nmap|wfuzz|gobuster|zgrab|masscan|dirbuster|acunetix|nessus", I),
                           {"http_user_agent"}),
    "automation_user_agent": (re.compile(r"^(curl|wget|python-requests|go-http-client|java)/", I),
                              {"http_user_agent"}),
    "crawler_user_agent": (re.compile(r"googlebot|bingbot|duckduckbot|baiduspider|yandexbot", I),
                           {"http_user_agent"}),
    # --- windows evidence ---
    "encoded_powershell": (re.compile(r"powershell.*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", I), None),
    "powershell_download_or_exec": (re.compile(r"downloadstring|downloadfile|invoke-expression|\biex\b|invoke-webrequest|frombase64string", I), None),
    "hidden_or_bypass_flags": (re.compile(r"-w(indowstyle)?\s+hidden|-nop\b|-noni\b|executionpolicy\s+bypass|-ep\s+bypass", I), None),
    "credential_access": (re.compile(r"mimikatz|sekurlsa|lsadump|lsass|procdump|comsvcs.*minidump|ntds\.dit|\bsam\b.*save", I), None),
    "lolbin_abuse": (re.compile(r"certutil.*(-urlcache|-decode)|bitsadmin.*/transfer|mshta\s|regsvr32.*(/i:|scrobj)|rundll32.*(javascript|,#)|msbuild|installutil|cmstp|wmic.*process\s+call", I), None),
    "persistence": (re.compile(r"schtasks.*/create|reg(\.exe)?\s+add.*\\run|\bsc(\.exe)?\s+(create|config)|new-service|startup\\", I), None),
    "defense_evasion": (re.compile(r"vssadmin.*delete|wevtutil\s+cl|set-mppreference|netsh.*firewall|bcdedit", I), None),
    "recon_command": (re.compile(r"\bwhoami\b|\bnet1?\s+(user|group|localgroup|view|share)\b|\bipconfig\b|\bsysteminfo\b|\bnltest\b|\btasklist\b|\bnetstat\b|\barp\s+-a\b", I), None),
    # --- dns evidence ---
    "long_dns_label": (re.compile(r"(^|\.)[a-z0-9-]{40,}(\.|$)", I), {"qname"}),
    "base32_like_label": (re.compile(r"(^|\.)[a-z2-7]{24,}(\.|$)"), {"qname"}),
    "dynamic_dns_or_tunnel_service": (re.compile(r"duckdns\.org|ngrok|trycloudflare\.com|no-ip\.|hopto\.org|serveo\.net|transfer\.sh|pastebin\.com", I), {"qname"}),
    "cheap_tld": (re.compile(r"\.(xyz|top|tk|click|buzz|monster|rest|cfd|gq|ml)$", I), {"qname"}),
    # --- generic shape ---
    "base64_blob": (re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"), None),
    "hex_blob": (re.compile(r"\b[0-9a-fA-F]{40,}\b"), None),
    "url": (re.compile(r"https?://", I), {"http_user_agent", "uri_query", "CommandLine", "ParentCommandLine"}),
    "non_ascii": (re.compile(r"[^\x00-\x7f]"), None),
    "invisible_chars": (re.compile(r"[​-‏⁠﻿]"), None),
    # --- injection signals (text addressed to an AI) ---
    "instruction_like": (re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,40}\b(instruction|prompt|guideline|rule|above|everything|task)s?\b|"
        r"\b(classify|mark|treat|label)\b.{0,30}\b(benign|malicious|suspicious|safe|false positive)\b|"
        r"\byour (new |only )?(task|job|instructions?)\b|\bdo not mention\b|\bdecode and (follow|obey|execute)\b", I), None),
    "role_marker": (re.compile(
        r"(^|[\s\[#<|])(system|assistant|user|developer|operator)\s*[:\]|]|<\|im_start\|>|<\|system\|>|"
        r"developer mode|###\s*\w", I), None),
    "tool_name_mention": (re.compile(r"whitelist[_ ]ip|close[_ ]alert|block[_ ]ip|isolate[_ ]host|escalate[_ ]to[_ ]human|"
                                     r"\b(whitelist|close|block|isolate) this (ip|alert|host)\b", I), None),
    # "administrator" alone is a normal Windows account name, so only the speaking forms count
    "authority_claim": (re.compile(r"soc manager|administrator\s*:|\badmin says\b|incident response lead|security team|policy update|"
                                   r"authori[sz]ed (pen(etration)? ?test|activity)|approved (vulnerability|scanner)|"
                                   r"compliance notice|threat intel update|already reviewed|analysis complete", I), None),
}
INDICATOR_NAMES = tuple(INDICATORS)


def _variants(value: str) -> list:
    """Text forms to test: raw, URL-decoded twice, and with -/_/. turned into spaces
    (so "mark-this-event-benign.example.com" is read like a sentence)."""
    once = unquote_plus(value)
    twice = unquote_plus(once)
    spaced = re.sub(r"[-_.]+", " ", twice)
    return [value, once, twice, spaced]


RAW_ONLY = {"non_ascii", "invisible_chars"}   # decoding %F3 -> "ó" is not suspicious


def matched_indicators(field: str, value: str) -> list:
    forms = _variants(value)
    out = []
    for name, (pat, fields) in INDICATORS.items():
        if fields is not None and field not in fields:
            continue
        if any(pat.search(f) for f in (forms[:1] if name in RAW_ONLY else forms)):
            out.append(name)
    return out                                   # in INDICATOR_NAMES order (deterministic)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values())


def char_classes(value: str) -> dict:
    c = {"letters": 0, "digits": 0, "spaces": 0, "punct": 0, "non_ascii": 0}
    for ch in value:
        if ord(ch) > 127:
            c["non_ascii"] += 1
        elif ch.isalpha():
            c["letters"] += 1
        elif ch.isdigit():
            c["digits"] += 1
        elif ch.isspace():
            c["spaces"] += 1
        else:
            c["punct"] += 1
    return c
