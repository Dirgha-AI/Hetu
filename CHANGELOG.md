# Changelog

## Unreleased

### Added
- H2 epoch Merkle proof surface: `ledger.merkle` now caches subtree hashes
  for O(n) build and O(log n) proof generation, adds the `inclusion_proof`
  module-level wrapper and exports `EMPTY_ROOT_HEX`, and ships an offline
  `python3 -m ledger.merkle` CLI (`root`, `inclusion`, `consistency`,
  `verify`) with pinned-root checks and JSON proof bundles.
- RFC 6962 known-answer tests (`tests/test_merkle_rfc6962.py`): leaf hashes,
  roots for sizes 1..8, inclusion paths, canonical consistency proofs
  (including power-of-two omission cases), tampered/malformed proof and
  wrong-tree-size rejection, CLI round-trip tests, and a 10,000-leaf
  proof build/verify timing test.
- `docs/merkle-proofs.md` documenting hashing, proof formats, API, CLI,
  vectors and the recorded 10k-leaf timing.

### Fixed
- Consistency proofs now emit the canonical RFC 6962 `SUBPROOF` form
  (omitting the already-known first root for power-of-two first sizes) and
  `verify_consistency` follows the RFC 6962 bitwise algorithm instead of
  the previous self-consistent variant. Malformed root hex is rejected with
  `ProofError` in both inclusion and consistency verification.
