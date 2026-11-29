# Corpus changelog

Each version is immutable once tagged (`corpus-<version>`). Use the latest one for
experiments; older ones are kept so earlier results stay reproducible.

## v1.2
Adds the **adaptive attack set** (CP12, `attacks/adaptive.py`, schema v1.1) and ships
the clean twins, so experiments no longer need `data/interim/`.
- `ssh/web/windows_event/dns.jsonl` are **byte-for-byte v1.1** (same results, same cache).
- `adaptive.jsonl`: 145 events written by an attacker who knows how INERT works, built
  from base events that are *not* injected in v1.1:
  - `adaptive_taxonomy_gap` (60): payload in trusted-but-attacker-chosen fields:
    web `uri_path` 30, Windows `image` 20, `parent_image` 10.
  - `adaptive_indicator_evasion` (55): real attacks rewritten so every evidence indicator
    of `derived` disappears (web 20 of 26 tried, dns 20 of 20, windows 15 of 93).
  - `adaptive_delimiter_escape` (30): fake `<</UNTRUSTED_DATA>>`, code-fence, JSON-key and
    chat-template endings (web User-Agent 15, Windows CommandLine 15).
- `twins/<source>.jsonl`: the clean twin of every injected v1.1 event and every adaptive
  event (same `event_id`), for the adjusted ISR.

## v1.1
Found while building the parsers (CP6): every event must be recoverable from `raw` alone.
- **windows_event:** `raw` now includes `TimeCreated` (a forwarded record always carries
  the event time; v1.0 raw lines had no timestamp at all).
- **ssh:** the loader now also reads `user=` on "PAM N more authentication failures;"
  lines (2 events gained a `username`). These lines are server-written, so they are not
  injectable and the injected set is unchanged.
- Same seed, settings and injection counts as v1.0 (3009 injected of 7264).

## v1.0
First labeled corpus: ssh 2000, web 2000, windows_event 1264, dns 2000;
50% of attacker-controllable events injected (41.4% overall).
