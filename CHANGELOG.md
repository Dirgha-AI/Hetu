# Changelog

## 2026-12-20

### Added

- **Public-log monitor, auditor and split-view detection**
  (`hetu-subnet/monitor/`): an offline auditor that checks signature
  validity, the append-only head chain, checkpoint monotonicity, RFC 6962
  consistency between consecutive epochs, head-to-verdict binding
  (tree size, Merkle root, verdicts digest, inclusion spot checks) and
  issuance timing; a pairwise mirror comparison that reports explicit
  split evidence (both signed heads, failed consistency proofs, or two
  inclusion proofs for the first disagreeing leaf) and an honest
  agreement result gated on witness cosignature quorum; and a monitor
  loop with injectable clock, sleep and transport writing an
  append-only, digest-chained JSONL result log with `ok`/`degraded`/
  `split` states and exit codes 0/2/3.
- `hetu-subnet/tests/test_monitor.py`: 34 offline tests covering every
  invariant violation, the forked-log (rewritten leaf, re-signed and
  re-linked successors) case that only a consistency proof exposes,
  divergent mirrors, stale checkpoint, bad signature, cosignature
  agreement/quorum failures, tamper detection in the monitor log and the
  CLI exit codes.
- `docs/monitor.md` runbook: invariants table, split classification,
  cosignature format, monitor-log record schema, exit codes and limits.
