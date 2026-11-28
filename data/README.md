# data/

- `download_datasets.py` - fetches seed datasets into `raw/` (git-ignored)
- `raw/` - downloaded sources (Loghub OpenSSH, EVTX-ATTACK-SAMPLES, CSIC 2010)
- `interim/` - clean events from the loaders/generators (git-ignored, regenerated)
- `corpus/<version>/` - final labeled corpus: one JSONL per source + `manifest.json`
  (settings, counts, sha256 of every file). Committed and tagged `corpus-<version>`.

Rebuild everything from scratch:
    python data/download_datasets.py
    python -m attacks.generators.load_ssh
    python -m attacks.generators.load_evtx      # slow, ~10 min
    python -m attacks.generators.gen_web
    python -m attacks.generators.gen_dns
    python -m attacks.build_corpus --version v1.0

Run from the repo root:
    python data/download_datasets.py
CSIC 2010 comes from a pinned GitHub mirror (the official site is often offline).
