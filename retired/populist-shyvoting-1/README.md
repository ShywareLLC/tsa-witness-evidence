# populist-shyvoting-1 (retired 2026-11-22)

Populist's first chain, used for alpha acceptance testing, retired at height
3,993,106 when Populist started `populist-000001`. Its timestamped checkpoints
are in `evidence/` at the top of this repository.

- `archive.json`: the chain's public record, made by `shyvoting-retire` from the
  stopped chain. Poll definitions, tallies, every ballot's ID and choices, each
  poll's ballot root and participant root and count, and the leaves that rebuild
  the final app hash. Participant identity hashes and voter key hashes were
  dropped. Its own `kept`, `dropped` and `verify` fields say exactly what and how.
- `genesis.json`: the chain's genesis (chain ID, start time, validator public key).

Verify with `shyvoting-retire verify --archive archive.json` (ShywareLLC/core), or
by hand following the archive's `verify` field.
