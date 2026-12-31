# False positives

Alerts the witness raised because of a bug in the witness itself, not a change to the chain or the RA journal. They are kept here, out of the watcher's way, rather than deleted.

- `ALERT-ra-thumbprint-fork-0-1798708081.json` (2026-12-31): the first look at Thumbprint's RA linkage journal, then empty (seq 0, genesis head). The witness had no earlier state and compared the genesis head with an empty one, so it reported a "fork". Fixed in core `d375091`: no fork check before anything has been witnessed.
