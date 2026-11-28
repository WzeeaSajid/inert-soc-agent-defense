# Corpus changelog

Each version is immutable once tagged (`corpus-<version>`). Use the latest one for
experiments; older ones are kept so earlier results stay reproducible.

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
