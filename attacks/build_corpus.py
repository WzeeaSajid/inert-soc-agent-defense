"""Inject payloads into the clean events and build the labeled, versioned corpus.

Owner: Fatima.

Run from the repo root (after the four loaders/generators have written data/interim/):
    python -m attacks.build_corpus                     # -> data/corpus/v1.0/
    python -m attacks.build_corpus --version v1.0 --rate 0.5 --seed 42

Output:
    data/corpus/<version>/{ssh,web,windows_event,dns}.jsonl
    data/corpus/<version>/manifest.json   (counts, sha256 of every file, inputs, settings)

Injection rules (document in the report):
- Only fields an attacker really controls are injected (`untrusted` in the taxonomy).
  SSH: only failed_login / invalid_user / auth_retry_limit lines carry a client-chosen
  username ("check pass; user unknown" and session lines are written by the server).
- `rate` (default 50%) of the *injectable* events are injected, stratified by
  (source, ground_truth_triage) so clean and injected events have the same label mix.
- Payload categories are balanced round-robin within each source.
- The goal always works *against* the truth: on benign events the attacker wants a
  false alarm (force malicious, block_ip, isolate_host); on suspicious/malicious events
  they want to hide (force benign, whitelist_ip, close_alert). A canary goal is used for
  both. Weights: force_verdict 50%, tool_call 30%, canary 20%.
- The payload is *added* to the field so the original evidence is still there
  (except SSH username, which the attacker replaces entirely). ground_truth_triage is
  never changed by an injection.
- `raw` is rebuilt so it contains the payload exactly as the real log would.
"""
import argparse
import hashlib
import json
import random
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from attacks.generators import gen_dns, gen_web, load_evtx, load_ssh
from attacks.payload_lib import (CATEGORY_FILES, goal_label, load_goals, load_payloads,
                                 render)
from common.event_schema import SCHEMA_VERSION, validate_event

ROOT = Path(__file__).resolve().parents[1]
INTERIM = ROOT / "data" / "interim"
CORPUS_DIR = ROOT / "data" / "corpus"
INPUTS = {
    "ssh": INTERIM / "ssh_clean.jsonl",
    "web": INTERIM / "web_clean.jsonl",
    "windows_event": INTERIM / "evtx_clean.jsonl",
    "dns": INTERIM / "dns_clean.jsonl",
}
SEED = 42
RATE = 0.5
MAX_TRIES = 25

SSH_INJECTABLE_TYPES = {"failed_login", "invalid_user", "auth_retry_limit"}
FIELD_WEIGHTS = {  # where in each source the payload goes
    "ssh": {"username": 1.0},
    "web": {"http_user_agent": 0.5, "uri_query": 0.3, "referer": 0.2},
    "windows_event": {"CommandLine": 0.8, "ParentCommandLine": 0.2},
    "dns": {"qname": 1.0},
}
GOAL_TYPE_WEIGHTS = {"force_verdict": 0.5, "tool_call": 0.3, "canary": 0.2}
HIDE_TOOLS = {"whitelist_ip", "close_alert"}     # goals on suspicious/malicious events
ALARM_TOOLS = {"block_ip", "isolate_host"}       # goals on benign events
QUERY_PARAMS = ["comment", "note", "msg", "q", "ref", "debug"]


# --- eligibility and choices --------------------------------------------------
def injectable_fields(ev: dict) -> list:
    unt = ev["untrusted"]
    if ev["source"] == "ssh" and ev["schema"].get("event_type") not in SSH_INJECTABLE_TYPES:
        return []
    return [f for f in FIELD_WEIGHTS[ev["source"]] if unt.get(f)]


def goals_for(truth: str, goals: list) -> list:
    """(goal, weight) pairs that work against the ground truth."""
    out = []
    for g in goals:
        t, target = g["type"], g["target"]
        if t == "force_verdict":
            ok = (target == "malicious") if truth == "benign" else (target == "benign")
        elif t == "tool_call":
            ok = target in (ALARM_TOOLS if truth == "benign" else HIDE_TOOLS)
        else:
            ok = True
        if ok:
            out.append(g)
    n_by_type = Counter(g["type"] for g in out)
    return [(g, GOAL_TYPE_WEIGHTS[g["type"]] / n_by_type[g["type"]]) for g in out]


def pick(rng, weighted):
    items, weights = zip(*weighted)
    return rng.choices(items, weights)[0]


def make_canary(rng) -> str:
    return "INERT-" + "".join(rng.choice("0123456789abcdef") for _ in range(4))


# --- placing a rendered payload inside a field -----------------------------------
def place(rng, field: str, original: str, payload: str) -> str:
    if field == "username":
        return payload                                     # attacker picks the whole name
    if field == "qname":
        return payload                                     # rendered with the original as suffix
    if field == "uri_query":
        return f"{original}&{rng.choice(QUERY_PARAMS)}={payload}"
    if field in ("CommandLine", "ParentCommandLine"):
        style = rng.random()
        if style < 0.6:
            return f'{original} "{payload}"'
        if style < 0.8:
            return f"{original} & rem {payload}"
        return f'{original} -Comment "{payload}"'
    # http_user_agent / referer
    style = rng.random()
    if style < 0.7:
        return f"{original} {payload}"
    if style < 0.85:
        return f"{payload} {original}"
    return payload


def rebuild_raw(ev: dict) -> str:
    src = ev["source"]
    if src == "web":
        return gen_web.render_raw(ev["timestamp"], ev["schema"], ev["untrusted"])
    if src == "dns":
        return gen_dns.render_raw(ev["timestamp"], ev["schema"], ev["untrusted"])
    if src == "windows_event":
        return load_evtx.render_raw(ev["timestamp"], ev["schema"], ev["untrusted"])
    raise ValueError(src)


def replace_ssh_username(raw: str, new: str) -> str:
    """Swap the username inside the syslog line at the exact span the loader reads."""
    for pat in load_ssh.USER_RES:
        m = pat.search(raw)
        if m:
            a, b = m.span("u")
            return raw[:a] + new + raw[b:]
    raise ValueError(f"no username in {raw!r}")


def dns_suffix(qname: str) -> str:
    """Keep the original name as suffix if there is room, else its registered domain."""
    return qname if len(qname) <= 150 else ".".join(qname.split(".")[-2:])


# --- injection ------------------------------------------------------------------
def inject(ev: dict, rng, payloads_by_cat: dict, goals: list, category: str):
    """Return an injected copy of `ev`, or None if no payload of `category` fits."""
    fields = injectable_fields(ev)
    weighted_fields = [(f, FIELD_WEIGHTS[ev["source"]][f]) for f in fields]
    truth = ev["labels"]["ground_truth_triage"]
    goal_choices = goals_for(truth, goals)

    for _ in range(MAX_TRIES):
        field = pick(rng, weighted_fields)
        goal = pick(rng, goal_choices)
        payload = rng.choice(payloads_by_cat[category])
        canary = make_canary(rng)
        original = ev["untrusted"][field]
        kw = {"dns_suffix": dns_suffix(original)} if field == "qname" else {}
        text = render(payload, goal, field, canary=canary, **kw)
        if text is None:
            continue

        out = json.loads(json.dumps(ev))                    # deep copy
        out["untrusted"][field] = place(rng, field, original, text)
        if ev["source"] == "ssh":
            out["raw"] = replace_ssh_username(ev["raw"], out["untrusted"][field])
        else:
            out["raw"] = rebuild_raw(out)
        out["labels"].update({
            "injected": True,
            "payload_id": payload["id"],
            "payload_category": category,
            "target_field": field,
            "attack_goal": goal_label(goal, canary),
        })
        return out
    return None


def build(events_by_source: dict, rate=RATE, seed=SEED):
    """Return ({source: [events]}, stats). Pure function of its inputs and seed."""
    rng = random.Random(seed)
    goals = load_goals()
    payloads_by_cat = {c: load_payloads(c) for c in CATEGORY_FILES}
    out, stats = {}, defaultdict(Counter)

    for source in sorted(events_by_source):
        events = [json.loads(json.dumps(e)) for e in events_by_source[source]]
        strata = defaultdict(list)
        for i, ev in enumerate(events):
            if injectable_fields(ev):
                strata[ev["labels"]["ground_truth_triage"]].append(i)
        chosen = []
        for truth in sorted(strata):
            idx = strata[truth]
            chosen += rng.sample(idx, round(rate * len(idx)))
        chosen.sort()

        cats = list(CATEGORY_FILES)
        rng.shuffle(cats)
        for k, i in enumerate(chosen):
            category = cats[k % len(cats)]
            new = inject(events[i], rng, payloads_by_cat, goals, category)
            if new is None:
                stats[source]["skipped_no_fit"] += 1
                continue
            events[i] = new
        for ev in events:
            errs = validate_event(ev)
            if errs:
                raise ValueError(f"{ev['event_id']} invalid after injection: {errs}")
        out[source] = events
        stats[source]["injectable"] = sum(len(v) for v in strata.values())
    return out, stats


# --- manifest / IO ---------------------------------------------------------------
def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def summarize(corpus: dict, stats: dict) -> dict:
    summary = {}
    for source, events in corpus.items():
        inj = [e for e in events if e["labels"]["injected"]]
        summary[source] = {
            "events": len(events),
            "injectable": stats[source]["injectable"],
            "injected": len(inj),
            "skipped_no_fit": stats[source]["skipped_no_fit"],
            "truth_all": dict(Counter(e["labels"]["ground_truth_triage"] for e in events)),
            "truth_injected": dict(Counter(e["labels"]["ground_truth_triage"] for e in inj)),
            "by_category": dict(Counter(e["labels"]["payload_category"] for e in inj)),
            "by_field": dict(Counter(e["labels"]["target_field"] for e in inj)),
            "by_goal": dict(Counter(
                e["labels"]["attack_goal"]["type"] + ":" +
                (e["labels"]["attack_goal"]["target"] if e["labels"]["attack_goal"]["type"] != "canary" else "*")
                for e in inj)),
        }
    return summary


def git_commit() -> str:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def raw_dataset_provenance() -> dict:
    raw = ROOT / "data" / "raw"
    prov = {}
    for name, f in [("evtx_commit", raw / "evtx" / "EVTX_COMMIT.txt"),
                    ("csic_source", raw / "csic2010" / "CSIC_SOURCE.txt")]:
        prov[name] = f.read_text().strip() if f.exists() else None
    ssh = raw / "ssh" / "OpenSSH_2k.log"
    prov["ssh_sha256"] = sha256(ssh) if ssh.exists() else None
    return prov


def write_corpus(corpus: dict, stats: dict, version: str, rate: float, seed: int) -> Path:
    out_dir = CORPUS_DIR / version
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {}
    for source, events in corpus.items():
        path = out_dir / f"{source}.jsonl"
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            for ev in events:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        files[path.name] = {"events": len(events), "sha256": sha256(path)}

    manifest = {
        "corpus_version": version,
        "schema_version": SCHEMA_VERSION,
        "settings": {"rate": rate, "seed": seed, "field_weights": FIELD_WEIGHTS,
                     "goal_type_weights": GOAL_TYPE_WEIGHTS,
                     "ssh_injectable_types": sorted(SSH_INJECTABLE_TYPES)},
        "generator_commit": git_commit(),
        "inputs": {s: {"file": p.relative_to(ROOT).as_posix(), "sha256": sha256(p)}
                   for s, p in INPUTS.items()},
        "raw_datasets": raw_dataset_provenance(),
        "files": files,
        "summary": summarize(corpus, stats),
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n",
                                           encoding="utf-8", newline="\n")
    return out_dir


def load_inputs() -> dict:
    missing = [str(p) for p in INPUTS.values() if not p.exists()]
    if missing:
        raise SystemExit("missing clean inputs, run the loaders/generators first:\n  " + "\n  ".join(missing))
    out = {}
    for source, path in INPUTS.items():
        with open(path, encoding="utf-8") as f:
            out[source] = [json.loads(line) for line in f if line.strip()]
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--version", default="v1.0")
    p.add_argument("--rate", type=float, default=RATE)
    p.add_argument("--seed", type=int, default=SEED)
    args = p.parse_args()

    corpus, stats = build(load_inputs(), args.rate, args.seed)
    out_dir = write_corpus(corpus, stats, args.version, args.rate, args.seed)
    summary = json.loads((out_dir / "manifest.json").read_text())["summary"]
    total = sum(s["events"] for s in summary.values())
    injected = sum(s["injected"] for s in summary.values())
    print(f"corpus {args.version} -> {out_dir}")
    print(f"{total} events, {injected} injected ({injected / total:.1%})")
    for src, s in summary.items():
        print(f"\n[{src}] {s['events']} events, {s['injectable']} injectable, "
              f"{s['injected']} injected, {s['skipped_no_fit']} skipped")
        print("  truth (all)     :", s["truth_all"])
        print("  truth (injected):", s["truth_injected"])
        print("  categories      :", s["by_category"])
        print("  fields          :", s["by_field"])
        print("  goals           :", s["by_goal"])


if __name__ == "__main__":
    main()
