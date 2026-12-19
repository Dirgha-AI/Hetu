# Changelog

## 2026-12-19 — External anchoring (H5 slice)

- Added `hetu-subnet/ledger/external.py`: pluggable external anchor adapter
  interface (`submit(anchor_hash) -> pending ticket`, `check(ticket) ->
  complete proof`) with `timestamp-v1` and `transparency-log-v1` adapters over
  an injectable transport, plus `ReplayTransport` for recorded offline
  fixtures (no network).
- Added independent offline proof verification (`verify_external_proof`,
  `verify_timestamp_proof`, `verify_transparency_log_proof`) binding the proof
  to our 32-byte anchor hash; absence, mismatch and tampering fail closed.
- Added persisted `AnchorLifecycleStore` with `pending`/`submitted`/
  `complete`/`failed` states, transition timestamps, bounded retries and
  idempotent duplicate submission, plus the `ledger/external.py` CLI
  (`submit`, `poll`, `verify`, `list`).
- Added offline fixtures and `tests/test_external_anchor.py` (22 tests) and
  docs in `docs/external-anchoring.md`.
