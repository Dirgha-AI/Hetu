# Changelog

## 2026-12-19 — H1 verdict determinism spec + cross-implementation vectors

- Added `docs/VERDICT-DETERMINISM.md`: normative `hetu-verdict/1` contract for
  strict input normalization, RFC 8785 (JCS) canonical JSON, UTF-16 rule
  evaluation order, three-valued matcher truth table, forbid/unknown/deny
  tie-breaking, output schema, BLAKE2b-256 digests and error codes.
- Added Python reference (`hetu-subnet/verdict/reference.py`) and an
  independent Node.js implementation (`hetu-subnet/verdict/independent.mjs`)
  with its own strict JSON parser, JCS serializer and BigInt BLAKE2b-256; no
  new runtime dependencies.
- Added shared vectors (`hetu-subnet/verdict/vectors/verdict-vectors.json`,
  26 cases), a seeded SplitMix64 case generator (`hetu-subnet/verdict/generate.py`),
  a comparison harness with named JSON-path diffs (`hetu-subnet/verdict/check.py`)
  and CLI (`hetu-subnet/verdict/cli.py`).
- Added `hetu-subnet/tests/test_verdict_determinism.py`: shared vectors pinned
  to both implementations, generator determinism, parity with `policy.engine`
  decision fields, BLAKE2b block-boundary vectors, named-diff failure test and
  the H1 gate asserting 1,000 randomized cases (seed `20261219`) are
  byte-identical across both implementations.
- CI (`hetu-ci.yml`) installs Node 22 and runs the explicit 1,000-case
  determinism gate.
