<div align="center">
  <img src="assets/banner.png" alt="Dirgha Witness verifies signed counterexamples and reproduces verdicts" width="100%">

# Dirgha Witness (Hetu)

**A signed receipt says what happened. The witness proves it crossed a rule.**

</div>

Dirgha Witness is the adjudication module of Dirgha. Every agent action gets a rule, an owner, and a receipt. Dirgha is security, control and payment infrastructure for enterprise agents and robots.

This repository is the module's source. It is the `witness` module, and it installs from source.

## What it is

Dirgha Witness verifies signed, minimal counterexamples that show an agent crossed a rule declared in a signed policy manifest. A counterexample, called a witness, holds four things: the action, the boundary it crossed, the reproduction, and a signature.

Verification is deterministic and re-derivable. Two machines checking the same witness and manifest produce the same integer scores and the same Merkle epoch head, and neither asks a model anything.

## What it does

- **Recomputes the digest** over the canonical body instead of trusting the digest the witness carries.
- **Binds the manifest from its own bytes**, so a supplied manifest digest cannot stand in for the real one.
- **Requires the cited rule to match the signed wording**, byte for byte.
- **Replays every decidable rule matcher** over the recorded trace instead of re-sampling a model.
- **Scores in integers.** No floating point anywhere in the score path, because a float that rounds differently on another machine turns a verdict into an opinion.
- **Anchors the verdict.** RFC 6962 Merkle epoch heads with inclusion and consistency proofs, plus a 76-byte anchor that fits in a transaction comment.

## How it works

A verification run is a strict, fail-closed pipeline:

1. **Canonicalise** the witness (RFC 8785). A floating-point number anywhere in the input is a hard error.
2. **Verify** BLAKE3-256 over the canonical body and the Ed25519 signature over the digest.
3. **Bind** the manifest by recomputing its digest from the verifier's own bytes.
4. **Decide** each rule with a three-valued engine: satisfied, violated or undecidable. Undecidable is not a pass.
5. **Score** in integers, using a deny-by-default weighting.
6. **Record** the result as a ledger entry under a Merkle root.

Three rings keep the trust boundary visible, and code never crosses a ring inward as code, only as data or as a pinned, isolated process:

```text
 untrusted input                trust core                   settlement
 witness · tracekit · receipts │ ingest · bind · decide    │ Merkle epoch head
 pinned container              │ score · ledger            │ 76-byte anchor
```

The verifier can also ingest receipts it did not produce. Four formats are covered by the conformance vectors: Hetu, Dirgha Guard (`lokahi`), tracekit and vaara, four vectors each. The conformance table records 16 of 16 passing. Receipt ingestion adds trust revocation and idempotency, so replaying the same receipt twice does not double-count.

## Install

Python 3.11 or newer, from a clone. The verifier uses the standard library and a hash-pinned dependency lock; no package index install is published.

```bash
git clone https://github.com/Dirgha-AI/Hetu.git
cd Hetu
python3 tools/lock_requirements.py --check
```

## Quick verification

```bash
python3 -m unittest discover tests                    # unit and integration, including the transport tier

python3 conformance/run.py --vectors conformance/vectors

python3 -m ledger.merkle root --leaves leaves.json
python3 -m ledger.merkle inclusion --leaves leaves.json --index 5
python3 -m ledger.merkle verify --bundle inclusion.json --root <expected_root_hex>

python3 ledger/checkpoint.py verify \
  --checkpoint checkpoint.json --policy witness-policy.json \
  --head head.json --head-key <64-hex>
```

The checkpoint and witness runbook, with the signing recipe, rotation and exit codes, is in [`docs/checkpoint-witness.md`](docs/checkpoint-witness.md).

## Command-line tools

The repository ships one script, `hetu-subnet/dirgha-witness`, for external anchoring, and the monitor runs as a module from `hetu-subnet/`:

```bash
python3 hetu-subnet/dirgha-witness anchor timestamp --url https://tsa.example/ --head 7.head.json
cd hetu-subnet && python3 -m monitor.cli monitor --log path/to/log --once
```

`anchor` submits an epoch anchor hash to an external timestamp or transparency-log service and verifies the proof locally; see [`docs/external-anchor-client.md`](docs/external-anchor-client.md). `monitor` watches a public log's signed checkpoints offline; see [`docs/monitor.md`](docs/monitor.md). The replay image is `dirgha-witness-replay:verify` and the override is `DIRGHA_WITNESS_REPLAY_IMAGE`. The PyPI package named `hetu` is unrelated to this project.

## Status and roadmap

- **Verification runs offline today.** The core engine, the conformance kit, the Merkle ledger, checkpoint signing and threshold witnesses are tested offline.
- **The transport tier is loopback today.** It is tested offline; network deployment is planned.
- **The verifier is not a detector.** It adjudicates a counterexample someone produced. Finding the counterexample is Dirgha Guard's job, and the two are separate on purpose: a verifier that also guesses is a verifier you have to trust.
- **Settlement on a public network is planned.** The settlement state machine and audit receipts are in the tree; the bonded challenge path is scheduled.
- **Release channel.** Source install from this repository; no package index or GitHub release.
- **Versioning.** Version 0.1.0; the Dirgha module manifest records `witness` 0.1.0 from this repository's source.
- **Undecidable rules fail the witness.** A rule the engine cannot decide does not pass quietly.

## Links

- **Architecture:** [`docs/architecture.md`](docs/architecture.md)
- **Checkpoint and witness runbook:** [`docs/checkpoint-witness.md`](docs/checkpoint-witness.md)
- **Settlement design:** [`docs/settlement.md`](docs/settlement.md)
- **Security:** email [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject
- **Dirgha:** [github.com/Dirgha-AI/dirgha](https://github.com/Dirgha-AI/dirgha)

Apache-2.0.
