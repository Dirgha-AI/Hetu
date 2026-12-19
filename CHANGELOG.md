# Changelog

## 2026-12-19

### Added

- **Ledger checkpoints + threshold witness policy** (`hetu-subnet/ledger/checkpoint.py`):
  Ed25519-signed checkpoints over epoch heads with domain-separated witness
  cosignatures; m-of-n distinct-witness quorum verification; witness policy
  eras with quorum-signed rotation; offline `verify_checkpoint` and
  `publish_checkpoint` gate; CLI (`sign`, `cosign`, `verify`, `publish`,
  `rotate-policy`, `policy-digest`) with exit codes 0/2/3.
- `hetu-subnet/tests/test_checkpoint.py`: deterministic vectors, forged
  checkpoint rejection, insufficient quorum, valid quorum, duplicate/unknown
  witness rejection, policy rotation, publish gate and offline CLI.
- `docs/checkpoint-witness.md` runbook and README/architecture updates.
