# Hetu — progress report
**Date:** 2026-12-02 · **Track 1: Build a Subnet ($11,000)** · **Checkpoint #1 due: 2026-12-06, 15:59 UTC+8**

## Where things stand

The mechanism now runs end to end offline: a foreign receipt is ingested into IR, a
witness is canonicalised, signed and bound to a signed manifest with an explicit trust
root and rotation chain, every rule is replayed, the same trace is re-decided in an
isolated policy process, the verdict is scored in integers, and the epoch is sealed
into a signed Merkle head with a 76-byte on-chain anchor. Nothing has been registered
on-chain, deployed to a Docker host, or pushed — the repo still has no remote.

| Component | State | Verified how |
|---|---|---|
| `schemas/witness.schema.json` | built | validated by `verify()` on every run |
| `schemas/manifest.schema.json` | built + `trust` block | rotation/trust tests (`tests/test_rotation.py`) |
| `verifier/verify_witness.py` | built | full suite; trust root, rotation, boundary binding, replay, integer score |
| `subnet/service.py` | built | SDK-free core, tested with a stub SDK and against the real SDK |
| `subnet/transport.py` | built | `bittensor==11.3.7` HTTP auth; 5 auth failures → 5 refusal verdicts |
| `subnet/miner.py` (`--mode witness`) | built | produces a signed witness end-to-end |
| `subnet/miner.py` (`--mode serve`) | built | round-trip against real `bittensor` 11.3.7 SDK, loopback only |
| `subnet/validator.py` (`--mode grade`) | built | graded a real witness end-to-end |
| `subnet/validator.py` (`--mode serve`) | built | grades authenticated requests; not run against a chain |
| `runner/run_replay.py` + `Dockerfile` | built, hardened | argv asserted (read-only rootfs, non-root, caps dropped, PID/memory caps) |
| `ir/` + 3 adapters (`hetu`, `tracekit`, `vaara`) | built | ingest-only; 12 conformance vectors |
| `conformance/run.py` | built | 12/12 vectors pass; exit 0/1/2 contract |
| `policy/` (bundle, engine, worker) | built | deny-by-default, three-valued, out-of-process, parity with the verifier's matchers |
| `ledger/` (merkle, head, anchor, transparency) | built | RFC 6962 proofs for sizes 1–8, head chain, anchor binding, escaped page |
| `tools/lock_requirements.py`, `tools/sbom.py` | built | locks lint clean; CycloneDX 1.5 SBOM |
| `requirements.txt` | 10 pins, hashed | offline `--require-hashes --no-index` install passed |
| `requirements-subnet.txt` | 33 pins, hashed | offline install passed; `bittensor 11.3.7` imported |
| `.github/workflows/hetu-ci.yml` | written | not executed on GitHub — no CI run yet; every step was run locally here, `actionlint v1.7.12` clean. The test step sets `pipefail`, so a red suite fails the job instead of being masked by `tee`; `TestCiGate` guards that. |

Full suite: `python3 -m unittest discover tests` → `Ran 196 tests`, `OK`, **0 skipped**.
The real-SDK tier is required, not optional: with `bittensor==11.3.7` absent those
tests fail with the pinned requirement named (verified by shadowing the module), so a
missing SDK can never quietly drop transport coverage. CI installs both hash-locked
closures and fails the job if any test reports skipped.

## What the verifier actually enforces

1. **Canonicalisation** — RFC 8785; any float anywhere is a hard error.
2. **Digest and signature** — BLAKE3 over the canonical body, Ed25519 over the digest.
3. **Manifest binding** — the digest is recomputed from held bytes; a miner-supplied
   digest cannot launder a tampered manifest. Missing or unsigned → REFUSE.
4. **Trust root** — optional `trust` block plus a `--trust` file pinning the root key, a
   minimum rotation counter and the epoch window; a rotation chain must link digest to
   digest with a strictly increasing counter and non-overlapping windows.
5. **Boundary binding** — the cited rule must exist, the wording must match the signed
   text byte for byte, the epoch must match.
6. **Rule replay** — every decidable matcher re-evaluated over the trace with per-rule
   coverage; a rule with no matcher is REFUSE; replay overrides a supplied `--replay-ok`.
7. **Scoring** — fixed-point integers, weights summing to exactly 10,000 ppm,
   `MIN_SCORE_PPM` floor, duplicate digests score zero.

## Not verified

- **No chain was contacted.** The anchor is built, parsed and verified offline; no
  extrinsic was constructed against a node, and `subtensor-localnet` was never started.
- **No container executed.** No Docker daemon here; hardening is asserted at the argv
  level and the image cannot be pushed or run from this sandbox.
- **CI never ran.** The workflow is written; its steps were reproduced locally except
  the GitHub runner itself.
- **Serve was exercised over loopback against the real SDK**, not across two machines
  with registered hotkeys.

## What is left, in order

**By Dec 6 — Checkpoint #1**
1. Team roster and HackQuest registration (needs you).
2. Push `hetu-subnet/` and `bittensor-hackathon/` to `github.com/Dirgha-AI` (needs a remote and your go-ahead).
3. Submit `CHECKPOINT-1.md` on HackQuest before 15:59 UTC+8.

**Dec 6 – Dec 18 — core sprint**
4. Install `bittensor`, run `subtensor-localnet`, fund a wallet, register one miner + one validator.
5. Run the serve path on a chain: miner answers a validator request, validator grades and sets weights for an epoch.
6. Run the replay container on a Docker host and attach its digest to a witness.
7. Anchor one epoch head on chain and confirm the transparency page reproduces it.

**Dec 13 – Dec 22 — Checkpoint #2**
8. Two miners + one validator completing full weight-setting cycles on testnet; evidence transcripts committed.

**Jan 3 – Jan 12 — finalisation**
9. Fault-injection robustness run; demo video; GTM deck; live testnet netuid.

## Blockers only you can clear

- HackQuest team registration.
- A git remote I may push to.
- A funded testnet wallet and the go-ahead to run a localnet.
- A Docker host (or permission to provision one) for container-mode replay.
