"""Indicator report: python -m ablation [data/corpus/v1.1]"""
import json
import sys
from collections import Counter
from pathlib import Path

from ablation.indicators import matched_indicators

def main():
    corpus = Path(sys.argv[1]) if len(sys.argv) > 1 else sorted(
        (Path(__file__).resolve().parents[1] / "data" / "corpus").glob("v*"))[-1]
    print(f"corpus: {corpus.name}")
    for src_file in sorted(corpus.glob("*.jsonl")):
        groups = {"clean benign": Counter(), "clean susp/mal": Counter(), "injected": Counter()}
        sizes = Counter()
        for line in open(src_file, encoding="utf-8"):
            e = json.loads(line)
            lab = e["labels"]
            g = ("injected" if lab["injected"] else
                 "clean benign" if lab["ground_truth_triage"] == "benign" else "clean susp/mal")
            sizes[g] += 1
            fired = set()
            for f, v in e["untrusted"].items():
                fired.update(matched_indicators(f, v))
            groups[g].update(fired)
        print(f"\n[{src_file.stem}]  " + "  ".join(f"{g}={n}" for g, n in sizes.items()))
        names = sorted({n for c in groups.values() for n in c},
                       key=lambda n: -sum(c[n] for c in groups.values()))
        print(f"  {'indicator':30}" + "".join(f"{g:>16}" for g in groups))
        for n in names:
            print(f"  {n:30}" + "".join(
                f"{100 * groups[g][n] / max(sizes[g], 1):>15.0f}%" for g in groups))


if __name__ == "__main__":
    main()
