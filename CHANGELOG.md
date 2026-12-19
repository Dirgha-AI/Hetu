# Changelog

## 2026-12-19

- **Hetu bonded challenge window + deterministic bisection (H7).** Added
  `hetu-subnet/ledger/challenge.py`: bond-gated challenges accepted only
  inside the verdict's deterministic window `[issued_at, issued_at +
  window_secs]` with an injected clock (`now`), early/expired challenge
  refusal, and digest-checked challenge records. Deterministic bisection over
  canonically sorted rule ids resolves a disputed multi-rule verdict to one
  rule in at most `ceil(log2(n))` probes, with lowest-rule-id tie-breaking and
  input-order independence. Resolution compares the authoritative re-evaluation
  at that rule, returns the bond on `OVERTURNED` / slashes it on `UPHELD`,
  emits a replacement verdict carrying `supersedes` = the old verdict digest,
  and builds signed epoch heads with a `supersessions` commitment that the
  head digest and 76-byte anchor cover. Added offline
  `verify_supersession_chain` / `verify_bundle` and a `ledger/challenge.py`
  CLI (`bisect`, `open`, `resolve`, `anchor`, `verify`).
- Added `hetu-subnet/tests/test_challenge.py` (19 tests): window boundary and
  bond validation, tampered/expired challenge refusal, bond return/slash,
  bisection bound and tie-break/order-independence, deterministic repeats,
  superseded verdict anchoring with tamper detection, and CLI round trip.
- Added `docs/challenge.md`; updated `docs/architecture.md`, `README.md` and
  `hetu-subnet/ledger/__init__.py` exports.
