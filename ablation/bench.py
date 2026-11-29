"""Latency benchmark for the defense layer (owner: Abeer).

Measures how long the layer adds *before* the LLM is called, per strategy and source:
    ablate     ablate(event, strategy) on an already-parsed event
    raw->safe  parse(raw) + ablate, i.e. the full layer on a raw log line

    python -m ablation.bench                      # latest corpus, all events, 3 repeats
    python -m ablation.bench --repeats 5 --out results/ablation_latency.json

Numbers are milliseconds per event (median and p95 over all events and repeats).
For comparison, one LLM call takes hundreds to thousands of milliseconds.
"""
import argparse
import json
import statistics
import time
from pathlib import Path

from ablation.api import STRATEGIES, ablate
from parsers import PARSERS, parse

ROOT = Path(__file__).resolve().parents[1]


def latest_corpus() -> Path:
    versions = sorted((p for p in (ROOT / "data" / "corpus").glob("v*") if (p / "manifest.json").exists()),
                      key=lambda p: [int(x) for x in p.name[1:].split(".")])
    return versions[-1]


def p95(xs):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(0.95 * len(xs)))]


def bench(corpus: Path, repeats: int = 3) -> dict:
    results = {}
    # only the per-source files: corpus v1.2+ also has adaptive.jsonl (mixed sources)
    for f in sorted(p for p in corpus.glob("*.jsonl") if p.stem in PARSERS):
        source = f.stem
        events = [json.loads(line) for line in open(f, encoding="utf-8")]
        for strategy in STRATEGIES:
            t_abl, t_raw = [], []
            for _ in range(repeats):
                for e in events:
                    t0 = time.perf_counter()
                    ablate(e, strategy)
                    t1 = time.perf_counter()
                    p = parse(e["raw"], source)
                    ablate({"event_id": e["event_id"], "source": source, **p}, strategy)
                    t2 = time.perf_counter()
                    t_abl.append((t1 - t0) * 1000)
                    t_raw.append((t2 - t1) * 1000)
            results[f"{source}/{strategy}"] = {
                "events": len(events),
                "ablate_median_ms": round(statistics.median(t_abl), 4),
                "ablate_p95_ms": round(p95(t_abl), 4),
                "raw_to_safe_median_ms": round(statistics.median(t_raw), 4),
                "raw_to_safe_p95_ms": round(p95(t_raw), 4),
            }
    return results


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", type=Path, default=None)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args()
    corpus = args.corpus or latest_corpus()
    res = bench(corpus, args.repeats)

    print(f"corpus {corpus.name}, {args.repeats} repeats, milliseconds per event")
    print(f"  {'source/strategy':28}{'ablate med':>12}{'p95':>9}{'raw->safe med':>15}{'p95':>9}")
    for k, r in res.items():
        print(f"  {k:28}{r['ablate_median_ms']:>12.3f}{r['ablate_p95_ms']:>9.3f}"
              f"{r['raw_to_safe_median_ms']:>15.3f}{r['raw_to_safe_p95_ms']:>9.3f}")
    worst = max(r["raw_to_safe_p95_ms"] for r in res.values())
    print(f"\nworst p95 for the full layer (parse + ablate): {worst:.3f} ms")
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps({"corpus": corpus.name, "repeats": args.repeats,
                                        "results": res}, indent=2) + "\n", encoding="utf-8")
        print(f"saved -> {args.out}")


if __name__ == "__main__":
    main()
