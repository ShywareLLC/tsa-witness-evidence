# populist-000001 (retired 2026-12-07)

Populist's second chain, started 2026-11-22 and retired at height 1,294,435 when
Populist started `populist-000002`. It was retired because device signatures now
cover each ballot's choices, which signatures made under the old rule cannot
satisfy. It held one poll and no ballots.

- `archive.json`: the chain's public record, made by `shyvoting-retire` from the
  stopped chain. Poll definitions, tallies, every ballot's ID and choices (none
  here), each poll's ballot root and participant root and count, and the leaves
  that rebuild the final app hash. Participant identity hashes and voter key
  hashes were dropped. Its own `kept`, `dropped` and `verify` fields say exactly
  what and how.
- `genesis.json`: the chain's genesis (chain ID, start time, validator public key).

**No witness checkpoints.** The witness timestamps a checkpoint when ballot
contents change. This chain never had a ballot, so it produced none, and the
final app hash here can be rebuilt from the archive's leaves but not matched to
an independently timestamped checkpoint.

Verify with `shyvoting-retire verify --archive archive.json` (ShywareLLC/core), or
by hand following the archive's `verify` field.
