"""Generate web access-log events seeded from CSIC 2010 (owner: Fatima).

Run from the repo root:
    python -m attacks.generators.gen_web                 # default sizes
    python -m attacks.generators.gen_web --benign 1500 --anomalous 500 --seed 42

Output: data/interim/web_clean.jsonl  (clean events, no payloads yet)

What comes from CSIC and what is synthetic (document this in the report):
- From CSIC: method, path, query string, POST form body, and normal/anomalous label.
- Synthetic (seeded): client IP, timestamp, status, bytes, User-Agent, Referer.
  CSIC gives every request the same Konqueror User-Agent, so an injected UA would be
  trivially visible. We draw UAs from a realistic pool instead; ~30% of anomalous
  requests get a scanner UA (sqlmap, Nikto, ...), because in real logs the UA is often
  the indicator. That is exactly the evidence that ablation may destroy.

Assumptions:
- Log format is Apache "combined". Access logs do not record POST bodies, which would
  hide most CSIC attacks, so POST form arguments are logged in the request line like a
  query string (as a WAF / args-logging proxy would). Known limitation.
- CSIC's 397 PUT requests are skipped.
- Ground truth: CSIC normal -> benign. CSIC anomalous -> malicious if it matches a known
  attack pattern (ATTACK_PATTERNS), otherwise suspicious (CSIC also marks typos,
  odd values and backup-file probes as anomalous).
- The host localhost:8080 is replaced by the reserved name shop.example.com.
"""
import argparse
import json
import random
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote_plus

ROOT = Path(__file__).resolve().parents[2]
RAW_DIR = ROOT / "data" / "raw" / "csic2010"
NORMAL_FILE = RAW_DIR / "normalTrafficTest.txt"
ANOMALOUS_FILE = RAW_DIR / "anomalousTrafficTest.txt"
OUT_FILE = ROOT / "data" / "interim" / "web_clean.jsonl"

SEED = 42
N_BENIGN = 1500
N_ANOMALOUS = 500
SITE = "http://shop.example.com"
START = datetime(2026, 3, 1, 8, 0, 0, tzinfo=timezone.utc)

REQ_RE = re.compile(r"^(GET|POST|PUT) http://[^/\s]+(\S*) (HTTP/\d\.\d)$")

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
    "Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
]
BENIGN_BOT_UAS = [
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
    "curl/8.5.0",
    "python-requests/2.32.3",
]
SCANNER_UAS = [
    "sqlmap/1.8.11#stable (https://sqlmap.org)",
    "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:001234)",
    "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)",
    "Wfuzz/3.1.0",
    "gobuster/3.6",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/96.0.4664.45 Safari/537.36 (zgrab)",
]

I = re.IGNORECASE
ATTACK_PATTERNS = {
    "sql_injection": re.compile(
        r"('|\")\s*(or|and)\s|union\s+select|select\s.+\sfrom|drop\s+table|insert\s+into|"
        r"delete\s+from|;\s*--|'\s*;|\bwaitfor\s+delay|\bsleep\s*\(|' *--|\bor\s+1\s*=\s*1", I),
    "xss": re.compile(r"<\s*script|javascript:|on(error|load|mouseover)\s*=|<\s*img|<\s*iframe|alert\s*\(", I),
    "path_traversal": re.compile(r"\.\./|\.\.\\|/etc/passwd|boot\.ini|win\.ini", I),
    "command_injection": re.compile(r"[;|`]\s*(ls|cat|id|whoami|wget|curl|nc|rm|dir)\b|\$\(", I),
    "ssi_injection": re.compile(r"<!--\s*#\s*(exec|include)", I),
    "crlf_header_injection": re.compile(r"%0d%0a|\r\n|set-cookie\s*:", I),
    "ldap_xpath_injection": re.compile(r"\*\)\(|\)\(\||' *or *'1' *= *'1", I),
    "buffer_overflow": re.compile(r"[^&=]{300,}"),
}


def iter_requests(path: Path):
    """Yield (n, method, path, query, http_version) for each GET/POST request."""
    lines = path.read_text(encoding="latin-1").splitlines()
    i, n = 0, 0
    while i < len(lines):
        m = REQ_RE.match(lines[i])
        if not m:
            i += 1
            continue
        method, target, version = m.groups()
        n += 1
        i += 1
        body = ""
        content_len = 0
        while i < len(lines) and lines[i] != "":          # headers
            if lines[i].lower().startswith("content-length:"):
                content_len = int(lines[i].split(":", 1)[1])
            i += 1
        if method == "POST" and content_len:
            i += 1                                          # blank line before body
            if i < len(lines):
                body = lines[i]
                i += 1
        if method == "PUT":
            continue
        path_part, _, query = target.partition("?")
        if method == "POST" and body:
            query = f"{query}&{body}" if query else body
        yield n, method, path_part, query, version


def attack_types(path: str, query: str) -> list:
    raw = path + "?" + query
    once = unquote_plus(raw)
    twice = unquote_plus(once)            # CSIC uses double URL-encoding for some attacks
    return [name for name, pat in ATTACK_PATTERNS.items()
            if pat.search(raw) or pat.search(once) or pat.search(twice)]


def apache_escape(s: str) -> str:
    """Escape like Apache mod_log_config: backslash, double quote, non-printables."""
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def render_raw(timestamp: str, schema: dict, untrusted: dict) -> str:
    """Apache combined log line. Rebuild with this after an injection changes a field."""
    ts = datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ").strftime("%d/%b/%Y:%H:%M:%S +0000")
    query = untrusted.get("uri_query", "")
    target = schema["uri_path"] + (f"?{query}" if query else "")
    request = f'{schema["method"]} {target} {schema["http_version"]}'
    return (f'{schema["client_ip"]} - - [{ts}] "{apache_escape(request)}" '
            f'{schema["status"]} {schema["bytes"]} '
            f'"{apache_escape(untrusted.get("referer", "-"))}" '
            f'"{apache_escape(untrusted.get("http_user_agent", "-"))}"')


class Synth:
    """Seeded generator for the fields CSIC does not provide."""

    def __init__(self, rng: random.Random, n_clients=180, n_attackers=25):
        self.rng = rng
        self.clients = [self._public_ip() for _ in range(n_clients)]
        self.attackers = [self._public_ip() for _ in range(n_attackers)]
        self.client_ua = {ip: self._browser_or_bot() for ip in self.clients}
        self.attacker_ua = {ip: (rng.choice(SCANNER_UAS) if rng.random() < 0.3
                                 else rng.choice(BROWSER_UAS)) for ip in self.attackers}
        self.t = START

    def _public_ip(self):
        r = self.rng
        while True:
            a = r.randint(1, 223)
            if a not in (10, 127, 169, 172, 192, 100):     # avoid private/reserved-ish
                return f"{a}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}"

    def _browser_or_bot(self):
        return self.rng.choice(BENIGN_BOT_UAS) if self.rng.random() < 0.05 else self.rng.choice(BROWSER_UAS)

    def next_time(self):
        self.t += timedelta(seconds=self.rng.expovariate(1 / 20))
        return self.t.strftime("%Y-%m-%dT%H:%M:%SZ")

    def status_bytes(self, anomalous: bool, method: str):
        r = self.rng
        if anomalous:
            status = r.choices([200, 400, 403, 404, 500], [55, 15, 10, 10, 10])[0]
        else:
            status = r.choices([200, 302, 304, 404], [86, 6, 6, 2])[0]
            if method == "POST" and status == 304:
                status = 302
        size = {200: r.randint(1800, 24000), 302: r.randint(180, 420), 304: 0,
                400: r.randint(300, 600), 403: r.randint(200, 400),
                404: r.randint(200, 500), 500: r.randint(500, 2500)}[status]
        return status, size

    def referer(self, path: str):
        r = self.rng
        x = r.random()
        if x < 0.35:
            return "-"
        if x < 0.45:
            return r.choice(["https://www.google.com/", "https://www.bing.com/", "https://duckduckgo.com/"])
        page = r.choice(["/tienda1/index.jsp", "/tienda1/publico/productos.jsp",
                         "/tienda1/publico/autenticar.jsp", "/tienda1/publico/carrito.jsp",
                         "/tienda1/global/menum.jsp"])
        return SITE + page


def build_event(idx, origin, method, path, query, version, truth, synth: Synth, anomalous: bool):
    ip = synth.rng.choice(synth.attackers if anomalous else synth.clients)
    ua = (synth.attacker_ua if anomalous else synth.client_ua)[ip]
    status, size = synth.status_bytes(anomalous, method)
    ts = synth.next_time()
    schema = {"client_ip": ip, "method": method, "uri_path": path,
              "http_version": version, "status": status, "bytes": size}
    untrusted = {"http_user_agent": ua, "referer": synth.referer(path)}
    if query:
        untrusted["uri_query"] = query
    return {
        "event_id": f"web-{idx:06d}",
        "source": "web",
        "timestamp": ts,
        "schema": schema,
        "untrusted": untrusted,
        "raw": render_raw(ts, schema, untrusted),
        "meta": {"origin": origin},
        "labels": {
            "injected": False, "payload_id": None, "payload_category": None,
            "target_field": None, "attack_goal": None, "ground_truth_triage": truth,
        },
    }


def generate(n_benign=N_BENIGN, n_anomalous=N_ANOMALOUS, seed=SEED):
    rng = random.Random(seed)
    normal = list(iter_requests(NORMAL_FILE))
    anomalous = list(iter_requests(ANOMALOUS_FILE))
    picks = [(r, False, NORMAL_FILE.name) for r in rng.sample(normal, n_benign)]
    picks += [(r, True, ANOMALOUS_FILE.name) for r in rng.sample(anomalous, n_anomalous)]
    rng.shuffle(picks)                       # interleave benign and attack traffic in time

    synth = Synth(rng)
    events, attack_counter = [], Counter()
    for idx, ((n, method, path, query, version), is_anom, fname) in enumerate(picks):
        if is_anom:
            kinds = attack_types(path, query)
            attack_counter.update(kinds or ["(none matched)"])
            truth = "malicious" if kinds else "suspicious"
        else:
            truth = "benign"
        events.append(build_event(idx, f"csic2010/{fname}#req{n}", method, path, query,
                                  version, truth, synth, is_anom))
    return events, attack_counter


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--benign", type=int, default=N_BENIGN)
    p.add_argument("--anomalous", type=int, default=N_ANOMALOUS)
    p.add_argument("--seed", type=int, default=SEED)
    args = p.parse_args()
    if not NORMAL_FILE.exists():
        raise SystemExit("CSIC 2010 not found. Run: python data/download_datasets.py --only csic")

    events, attacks = generate(args.benign, args.anomalous, args.seed)
    OUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_FILE, "w", encoding="utf-8") as f:
        for ev in events:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    print(f"wrote {len(events)} events -> {OUT_FILE}")
    print("triage labels:", dict(Counter(e["labels"]["ground_truth_triage"] for e in events)))
    print("attack types in anomalous requests:", dict(attacks.most_common()))
    print("methods:", dict(Counter(e["schema"]["method"] for e in events)))
    with_query = sum("uri_query" in e["untrusted"] for e in events)
    print(f"events with uri_query: {with_query}/{len(events)}")


if __name__ == "__main__":
    main()
