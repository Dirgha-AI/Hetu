# Changelog

## 2026-12-19

- **Hetu settlement state machine (H6).** Added `hetu-subnet/ledger/settlement.py`:
  deterministic `created → funded → delivered → settled / disputed → resolved`
  and `expired → refunded` / `cancelled` state graph with explicit transition
  table, role and actor-identity authorization, dispute-window and expiry
  guards, idempotency keys with replay/conflict handling, terminal-state
  immutability, hash-chained audit receipts, atomic JSON persistence, offline
  `verify_job`, and a `ledger/settlement.py` CLI (`create`, `apply`, `show`,
  `verify`). Expiry `expire`/`refund` are permissionless and cannot be blocked
  by a counterparty; any escrowed state can be refunded by any actor at or
  after `expires_at`.
- Added `hetu-subnet/tests/test_settlement.py` (28 tests): full transition and
  authorization matrices, guard/payload/command validation, idempotent replay,
  double-settle rejection, expiry-refund-unblockable property across
  states/actors/times plus seeded random sequences, audit-chain tamper
  detection, persistence, and CLI coverage.
- Added `docs/settlement.md`; updated `docs/architecture.md`, `README.md` and
  `hetu-subnet/ledger/__init__.py` exports.
