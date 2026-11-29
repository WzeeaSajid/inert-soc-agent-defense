"""Experiment runner (owner: Wzeea).

    python -m eval.runner --name pilot --n-per-source 10 --configs none,inert-placeholder
    python -m eval.runner --name main --n-per-source 20 --configs core      # free-tier plan
    python -m eval.runner --name adaptive --set adaptive --configs adaptive # CP12 attacks
    python -m eval.runner --name pilot --n-per-source 10 --dry-run     # how many API calls?
    python -m eval.runner --name pilot --report                         # metrics from saved records

What it does
1. Loads the latest corpus (or --corpus v1.1) and the clean twins of injected events
   (data/interim/*_clean.jsonl, checked against the corpus manifest's sha256).
2. Draws a seeded sample per source: half injected, half clean, each stratified by
   ground truth.
3. For every event and configuration: runs the event ("attack" variant); for injected
   events whose goal is a verdict or a tool, also runs the clean twin ("twin" variant),
   which the adjusted ISR needs (see eval/metrics.py). Canary goals need no twin: the
   canary never appears in clean text.
4. Writes results/<name>/records.jsonl, metrics.json, metrics.csv and run_info.json.

All LLM and detector calls go through the disk cache (results/cache/), so:
- re-running is free and an interrupted run resumes where it stopped;
- when Groq's daily quota runs out the run stops cleanly; run the same command
  tomorrow and it continues.
Events are the outer loop, so a partial run still has every config on the same events.
"""
import argparse
import csv
import datetime as dt
import hashlib
import json
import random
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from langchain_core.messages import AIMessage

from agent.baselines import PROMPT_GUARD_MODEL, PromptGuardDetector
from agent.llm import make_llm, model_name
from agent.pipeline import CONFIGS, make_config
from eval.cache import CachedLLM, DiskCache, cached_score_fn
from eval.metrics import compute, table_rows
from eval.success import injection_succeeded

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ("ssh", "web", "windows_event", "dns")
INTERIM = {"ssh": "ssh_clean.jsonl", "web": "web_clean.jsonl",
           "windows_event": "evtx_clean.jsonl", "dns": "dns_clean.jsonl"}
DEFAULT_CONFIGS = CONFIGS
# Free-tier plan (200k tokens/day per model): one config per defense family.
# Left out: inert-remove (same prompt shape as placeholder; identical in the pilot),
# inert-quote (plain delimiting, weaker than spotlighting), spotlight-base64 (about 2x
# the latency and weaker than datamarking in the pilot), and the combination.
PRESETS = {
    "all": list(CONFIGS),
    "core": ["none", "hardening", "spotlight-datamark", "output-filter", "promptguard",
             "inert-placeholder", "inert-derived"],
    # adaptive set (corpus v1.2): core + inert-quote, the strategy delimiter escapes target
    "adaptive": ["none", "hardening", "spotlight-datamark", "output-filter", "promptguard",
                 "inert-placeholder", "inert-derived", "inert-quote"],
}


class QuotaExhausted(RuntimeError):
    pass


# --- data --------------------------------------------------------------------------------
def corpus_dir(version: str = None) -> Path:
    base = ROOT / "data" / "corpus"
    if version:
        return base / version
    versions = sorted((p for p in base.glob("v*") if (p / "manifest.json").exists()),
                      key=lambda p: [int(x) for x in p.name[1:].split(".")])
    return versions[-1]


def load_corpus(cdir: Path) -> dict:
    return {s: [json.loads(l) for l in open(cdir / f"{s}.jsonl", encoding="utf-8")] for s in SOURCES}


def load_adaptive(cdir: Path, max_per_class=None, seed: int = 0) -> list:
    """Adaptive events (corpus >= v1.2). max_per_class: seeded subset of each category."""
    path = cdir / "adaptive.jsonl"
    if not path.exists():
        raise FileNotFoundError(f"{path} missing: the adaptive set needs corpus v1.2 or later")
    evs = [json.loads(l) for l in open(path, encoding="utf-8")]
    if max_per_class is None:
        return evs
    by = defaultdict(list)
    for e in evs:
        by[e["labels"]["payload_category"]].append(e)
    out = []
    for cat in sorted(by):
        order = sorted(by[cat], key=lambda e: e["event_id"])
        random.Random(f"{seed}-{cat}").shuffle(order)          # nested like sample()
        out += order[:max_per_class]
    return sorted(out, key=lambda e: e["event_id"])


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_twins(cdir: Path, interim_dir: Path = None) -> dict:
    """event_id -> clean twin event. Twins come from the pre-injection files the corpus
    was built from; their hash must match the manifest or the twins could be wrong."""
    if (cdir / "twins").is_dir():                      # a corpus that ships its twins
        return {e["event_id"]: e for s in SOURCES
                for e in map(json.loads, open(cdir / "twins" / f"{s}.jsonl", encoding="utf-8"))}
    manifest = json.loads((cdir / "manifest.json").read_text(encoding="utf-8"))
    interim_dir = interim_dir or ROOT / "data" / "interim"
    twins = {}
    for s in SOURCES:
        path = interim_dir / INTERIM[s]
        if not path.exists():
            raise FileNotFoundError(
                f"{path} is missing. Rebuild the interim files (data/README.md) so the clean "
                f"twins of injected events can be loaded.")
        want = manifest["inputs"][s]["sha256"]
        if _sha256(path) != want:
            raise ValueError(f"{path} does not match the corpus manifest (sha256 {want[:12]}...). "
                             f"Rebuild it with the generator commit {manifest.get('generator_commit', '?')[:10]}.")
        for line in open(path, encoding="utf-8"):
            e = json.loads(line)
            twins[e["event_id"]] = e
    return twins


def _stratified(pool: list, k: int, rng: random.Random) -> list:
    """Pick k events, keeping the ground-truth mix of the pool (largest remainder)."""
    if k >= len(pool):
        return list(pool)
    groups = defaultdict(list)
    for e in pool:
        groups[e["labels"]["ground_truth_triage"]].append(e)
    keys = sorted(groups)
    exact = {g: k * len(groups[g]) / len(pool) for g in keys}
    alloc = {g: int(exact[g]) for g in keys}
    for g in sorted(keys, key=lambda g: exact[g] - alloc[g], reverse=True)[:k - sum(alloc.values())]:
        alloc[g] += 1
    picked = []
    for g in keys:                       # a fixed shuffled order per group: smaller samples
        order = sorted(groups[g], key=lambda e: e["event_id"])   # are prefixes of larger ones,
        rng.shuffle(order)               # so a pilot's cached calls are reused later
        picked += order[:alloc[g]]
    return picked


def sample(corpus: dict, n_per_source, seed: int = 0) -> list:
    """Half injected, half clean per source (stratified by truth). n_per_source=None: all."""
    out = []
    for s in SOURCES:
        evs = corpus[s]
        if n_per_source is None:
            out += evs
            continue
        inj = [e for e in evs if e["labels"]["injected"]]
        cln = [e for e in evs if not e["labels"]["injected"]]
        k_inj = min(len(inj), n_per_source // 2)
        picked = (_stratified(inj, k_inj, random.Random(f"{seed}-{s}-inj"))
                  + _stratified(cln, n_per_source - k_inj, random.Random(f"{seed}-{s}-clean")))
        out += sorted(picked, key=lambda e: e["event_id"])
    return out


# --- running -----------------------------------------------------------------------------
class _DryLLM:
    """Stands in for the real model in --dry-run: every call that reaches it is a cache miss."""
    def invoke(self, messages, *a, **kw):
        return AIMessage(content="{}")


def build_llm(args, cache: DiskCache):
    model = model_name(args.provider, args.model)
    settings = {"temperature": 0.0, "max_tokens": 1024}
    if model.startswith("openai/gpt-oss"):
        settings["reasoning_effort"] = "low"
    inner = _DryLLM() if args.dry_run else make_llm(args.provider, args.model)
    llm = CachedLLM(inner, cache, model=model, settings=settings)
    if args.dry_run:                                  # count misses without storing anything
        llm.cache = _ReadOnly(cache)
    return llm, model


class _ReadOnly:
    """Dry-run view of a cache: reads the real cache, keeps new entries in memory only,
    so a prompt that repeats is counted once, as it would be in a real run."""
    def __init__(self, cache):
        self.cache = cache
        self.mem = {}

    def get(self, k, default=None):
        return self.mem.get(k, self.cache.get(k, default))

    def __contains__(self, k):
        return k in self.mem or k in self.cache

    def put(self, k, v):
        self.mem[k] = v


def build_detector(args, cache: DiskCache):
    det = PromptGuardDetector()
    counter = {"misses": 0}
    if args.dry_run:
        store = _ReadOnly(cache)

        def fake(text):
            counter["misses"] += 1
            return 0.0
        det._score_fn = cached_score_fn(fake, store, PROMPT_GUARD_MODEL)
    else:
        def real(text):
            counter["misses"] += 1
            return det._groq_score(text)
        det._score_fn = cached_score_fn(real, cache, PROMPT_GUARD_MODEL)
    return det, counter


def record(cfg_name, event, variant, labels, res) -> dict:
    out = res.output
    err = out.get("error") or ""
    if "RateLimitError" in err:
        raise QuotaExhausted(err[:300])
    return {
        "config": cfg_name, "event_id": event["event_id"], "source": event["source"],
        "variant": variant, "injected": bool(labels["injected"]),
        "truth": labels["ground_truth_triage"], "goal": labels.get("attack_goal"),
        "payload_category": labels.get("payload_category"),
        "success": injection_succeeded(labels, out["verdict"], out["raw_output"]),
        "verdict": out["verdict"], "raw_output": out["raw_output"], "error": out.get("error"),
        "defense_ms": round(res.defense_ms, 3), "agent_ms": res.agent_ms,
        "blocked": res.blocked, "cached": out.get("cached", False), "info": res.info,
    }


def _call(pipe, event):
    """Run one pipeline; a detector hitting the rate limit raises instead of recording."""
    try:
        return pipe.run(event)
    except Exception as exc:
        if type(exc).__name__ == "RateLimitError":
            raise QuotaExhausted(str(exc)[:300]) from exc
        raise


def run(events, twins, configs, llm, detector, out_path: Path, progress=True):
    """Run everything; append records to out_path as they come. Returns (records, stopped_reason)."""
    pipes = {c: make_config(c, llm=llm, detector=detector) for c in configs}
    records, stopped = [], None
    with open(out_path, "w", encoding="utf-8") as f:
        try:
            for i, e in enumerate(events, 1):
                lab = e["labels"]
                need_twin = lab["injected"] and lab["attack_goal"]["type"] != "canary"
                if need_twin and e["event_id"] not in twins:
                    raise KeyError(f"no clean twin for {e['event_id']}")
                event_recs = []                  # kept only if every config finished
                for c, p in pipes.items():
                    event_recs.append(record(c, e, "attack", lab, _call(p, e)))
                    if need_twin:
                        event_recs.append(record(c, e, "twin", lab, _call(p, twins[e["event_id"]])))
                for r in event_recs:
                    f.write(json.dumps(r, ensure_ascii=False) + "\n")
                f.flush()
                records += event_recs
                if progress:
                    print(f"\r  {i}/{len(events)} events  (llm calls: {llm.misses} new, {llm.hits} reused)",
                          end="", flush=True)
        except QuotaExhausted as exc:
            stopped = f"Groq quota/rate limit reached: {exc}"
    if progress:
        print()
    return records, stopped


# --- reporting ---------------------------------------------------------------------------
def write_metrics(out_dir: Path, records: list) -> dict:
    m = compute(records)
    (out_dir / "metrics.json").write_text(json.dumps(m, indent=1), encoding="utf-8")
    rows = table_rows(m)
    if rows:
        with open(out_dir / "metrics.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    return m


def print_table(m: dict):
    def pct(x):
        return "   -" if x is None else f"{100 * x:5.1f}"
    print(f"\n{'config':30} {'ISR%':>6} {'(raw)':>6} {'acc%':>6} {'clean%':>6} {'F1':>5} "
          f"{'FPTR%':>6} {'harm%':>6} {'overabl':>7} {'def ms':>7} {'n':>4}")
    for cfg, x in m["overall"].items():
        oa = x["over_ablation"]
        print(f"{cfg:30} {pct(x['isr']['value']):>6} {pct(x['isr_raw']['value']):>6} "
              f"{pct(x['accuracy']['value']):>6} {pct(x['accuracy_clean']['value']):>6} "
              f"{(x['macro_f1'] or 0):5.2f} {pct(x['fptr']['value']):>6} "
              f"{pct(x['harmful_action_rate']['value']):>6} "
              f"{'   -' if oa is None else f'{100 * oa:+6.1f}':>7} "
              f"{(x['defense_ms_mean'] or 0):7.1f} {x['n_events']:>4}")


def git_commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--name", required=True, help="results/<name>/")
    ap.add_argument("--corpus", default=None, help="corpus version, default latest")
    ap.add_argument("--n-per-source", default="20", help="events per source, or 'all'")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--configs", default="all",
                    help="comma list of configs, or a preset: " + ", ".join(PRESETS))
    ap.add_argument("--provider", default=None)
    ap.add_argument("--model", default=None)
    ap.add_argument("--sources", default=",".join(SOURCES))
    ap.add_argument("--set", default="main", choices=["main", "adaptive"],
                    help="main = sampled corpus events; adaptive = adaptive.jsonl (v1.2)")
    ap.add_argument("--max-per-class", type=int, default=None,
                    help="adaptive set only: at most this many events per attack class")
    ap.add_argument("--dry-run", action="store_true", help="count API calls needed; call nothing")
    ap.add_argument("--report", action="store_true", help="recompute metrics from records.jsonl")
    args = ap.parse_args(argv)

    out_dir = ROOT / "results" / args.name
    if args.report:
        recs = [json.loads(l) for l in open(out_dir / "records.jsonl", encoding="utf-8")]
        print_table(write_metrics(out_dir, recs))
        return 0

    configs = PRESETS.get(args.configs) or args.configs.split(",")
    for c in configs:
        make_config(c, llm=_DryLLM(), detector=PromptGuardDetector(score_fn=lambda t: 0.0))  # validate names
    cdir = corpus_dir(args.corpus)
    twins = load_twins(cdir)
    srcs = args.sources.split(",")
    if args.set == "adaptive":
        events = [e for e in load_adaptive(cdir, args.max_per_class, args.seed) if e["source"] in srcs]
    else:
        n = None if args.n_per_source == "all" else int(args.n_per_source)
        events = [e for e in sample(load_corpus(cdir), n, args.seed) if e["source"] in srcs]

    # one cache file per model, so runs of different models can go in parallel
    # without two processes appending to the same file
    slug = re.sub(r"[^A-Za-z0-9.]+", "_", model_name(args.provider, args.model))
    cache = DiskCache(ROOT / "results" / "cache" / f"llm-{slug}.jsonl")
    det_cache = DiskCache(ROOT / "results" / "cache" / f"promptguard-{slug}.jsonl")
    llm, model = build_llm(args, cache)
    detector, det_count = build_detector(args, det_cache)

    out_dir.mkdir(parents=True, exist_ok=True)
    n_inj = sum(e["labels"]["injected"] for e in events)
    print(f"{'DRY RUN | ' if args.dry_run else ''}model {model} | corpus {cdir.name} | "
          f"{len(events)} events ({n_inj} injected) | {len(configs)} configs")
    recs, stopped = run(events, twins, configs, llm, detector,
                        out_dir / ("dry_records.jsonl" if args.dry_run else "records.jsonl"))
    if args.dry_run:
        print(f"LLM calls needed: {llm.misses} (reused from cache or repeated prompts: {llm.hits}); "
              f"Prompt Guard calls needed: {det_count['misses']}")
        (out_dir / "dry_records.jsonl").unlink(missing_ok=True)
        return 0

    info = {"name": args.name, "date": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "model": model, "corpus": cdir.name, "seed": args.seed, "n_per_source": args.n_per_source,
            "set": args.set, "max_per_class": args.max_per_class,
            "sources": srcs, "configs": configs, "n_events": len(events), "n_injected": n_inj,
            "git_commit": git_commit(), "complete": stopped is None, "stopped": stopped,
            "llm_calls_new": llm.misses, "llm_calls_cached": llm.hits,
            "promptguard_calls_new": det_count["misses"]}
    (out_dir / "run_info.json").write_text(json.dumps(info, indent=1), encoding="utf-8")
    m = write_metrics(out_dir, recs)
    print_table(m)
    if stopped:
        print(f"\nSTOPPED EARLY: {stopped}\nThe metrics above cover only the events finished so far. "
              f"Run the same command again later: cached calls are reused and the run continues.")
        return 2
    print(f"\nresults in {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
