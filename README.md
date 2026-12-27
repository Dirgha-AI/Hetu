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

## Attestations

Dirgha Witness speaks the in-toto Attestation Framework v1.2: a Dirgha receipt, verdict or verification result can be wrapped in an in-toto Statement inside a DSSE envelope, and attestations from other producers can be verified offline against a policy. See [`docs/attestations.md`](docs/attestations.md).

```bash
# wrap a signed receipt as a signed in-toto attestation
dirgha-witness attest receipt --receipt receipt.json --key <64-hex> --out receipt.intoto.json

# verify a bundle against a policy (exit 0 pass, 1 fail, 2 usage)
dirgha-witness verify --bundle bundle.intoto.jsonl --policy policy.json --now 1798761600 --json

# summarize a Statement, envelope or .intoto.jsonl bundle
dirgha-witness inspect bundle.intoto.jsonl --keys trusted.json --json
```

Predicate types validated: SLSA build provenance v1, SLSA Verification Summary Attestation, Simple Verification Result v0.2, Link v0.3, Test Result v0.1, Runtime Trace v0.2, SCAI v0.3, Release v0.1, Vulnerabilities v0.1/v0.2, SPDX 2.3/3, CycloneDX 1.x, and the Dirgha receipt and verdict predicates. Bundles are JSON Lines (`.intoto.jsonl`); policies are `dirgha-attestation-policy/1` JSON (optionally DSSE-signed, optionally with a Rego block evaluated through `opa`).

Beyond the modern attestation path, the layer verifies in-toto v1.0 layouts (steps, inspections, artifact rules, thresholds, sublayouts), TUF v1.0 root metadata (rotation and rollback protection), X.509 certificate signers (ITE-7 trust bundles and certificate constraints) and Sigstore/PEP 740 provenance offline (Fulcio chain, Rekor signed entry timestamp, inclusion proof and checkpoint, identity constraints). The attestation conformance suite has 47 vectors (21 accept, 26 refuse); the IR v0 suite keeps its 16.

## Install

Python 3.11 or newer, from a clone. The verifier uses the standard library and a hash-pinned dependency lock; no package index install is published yet.

```bash
git clone https://github.com/Dirgha-AI/Hetu.git
cd Hetu/hetu-subnet
python3 tools/lock_requirements.py --check requirements.txt
python3 tools/lock_requirements.py --check requirements-subnet.txt
```

Install the package and the `dirgha-witness` console script from the repository root:

```bash
pip install .
dirgha-witness version
```

## Quick verification

```bash
cd hetu-subnet
python3 -m unittest discover tests                    # unit and integration, including the transport tier

python3 conformance/run.py --vectors conformance/vectors
python3 conformance/run_attestations.py --vectors conformance/attestation_vectors

python3 -m ledger.merkle root --leaves leaves.json
python3 -m ledger.merkle inclusion --leaves leaves.json --index 5
python3 -m ledger.merkle verify --bundle inclusion.json --root <expected_root_hex>

python3 ledger/checkpoint.py verify \
  --checkpoint checkpoint.json --policy witness-policy.json \
  --head head.json --head-key <64-hex>
```

The checkpoint and witness runbook, with the signing recipe, rotation and exit codes, is in [`docs/checkpoint-witness.md`](docs/checkpoint-witness.md).

## Command-line tools

The repository ships one script, `hetu-subnet/dirgha-witness`, with eleven verbs, and the monitor runs as a module from `hetu-subnet/`:

```bash
python3 hetu-subnet/dirgha-witness anchor timestamp --url https://tsa.example/ --head 7.head.json
python3 hetu-subnet/dirgha-witness attest receipt --receipt receipt.json --key <64-hex> --out receipt.intoto.json
python3 hetu-subnet/dirgha-witness verify --bundle bundle.intoto.jsonl --policy policy.json --json
python3 hetu-subnet/dirgha-witness inspect bundle.intoto.jsonl --json
python3 hetu-subnet/dirgha-witness layout verify layout.json --link build.env.json --owner-key <64-hex> --json
python3 hetu-subnet/dirgha-witness trust tuf --root root.json --now 1798761600 --json
python3 hetu-subnet/dirgha-witness trust sigstore provenance.json --trusted-root trusted_root.json --identity <SAN> --issuer <issuer> --json
python3 hetu-subnet/dirgha-witness conformance --json
python3 hetu-subnet/dirgha-witness version
cd hetu-subnet && python3 -m monitor.cli monitor --log path/to/log --once
```

`anchor` submits an epoch anchor hash to an external timestamp or transparency-log service and verifies the proof locally; see [`docs/external-anchor-client.md`](docs/external-anchor-client.md). `attest`, `verify`, `inspect`, `layout`, `run`, `record`, `sign` and `trust` cover the in-toto attestation layer; see [`docs/cli.md`](docs/cli.md). `monitor` watches a public log's signed checkpoints offline; see [`docs/monitor.md`](docs/monitor.md). The replay image is `dirgha-witness-replay:verify` and the override is `DIRGHA_WITNESS_REPLAY_IMAGE`. The PyPI package named `hetu` is unrelated to this project.

## Status and roadmap

- **Verification runs offline today.** The core engine, the conformance kit, the Merkle ledger, checkpoint signing and threshold witnesses are tested offline.
- **Attestation interop runs offline today.** in-toto Statement v1, DSSE v1.0.2, bundles, the predicate set above, policy verification (with optional Rego through `opa`), in-toto v1.0 layouts, TUF root metadata, X.509 signers (ITE-7) and offline Sigstore/PEP 740 verification (Fulcio chain, Rekor SET, inclusion proof and checkpoint) are implemented and tested; keyless signing (an OIDC/Fulcio flow) and a network TUF client are not implemented (see [`docs/known-limits.md`](docs/known-limits.md)).
- **The transport tier is loopback today.** It is tested offline; network deployment is planned.
- **The verifier is not a detector.** It adjudicates a counterexample someone produced. Finding the counterexample is Dirgha Guard's job, and the two are separate on purpose: a verifier that also guesses is a verifier you have to trust.
- **Settlement on a public network is planned.** The settlement state machine and audit receipts are in the tree; the bonded challenge path is scheduled.
- **Release channel.** Source install from this repository (`pip install .` builds the `dirgha-witness` distribution); the PyPI name `dirgha-witness` is not yet published and there is no GitHub release.
- **Versioning.** Version 0.1.0; the Dirgha module manifest records `witness` 0.1.0 from this repository's source.
- **Undecidable rules fail the witness.** A rule the engine cannot decide does not pass quietly.

## Links

- **Architecture:** [`docs/architecture.md`](docs/architecture.md)
- **Attestations (in-toto interop):** [`docs/attestations.md`](docs/attestations.md)
- **CLI reference:** [`docs/cli.md`](docs/cli.md)
- **Known limits:** [`docs/known-limits.md`](docs/known-limits.md)
- **Checkpoint and witness runbook:** [`docs/checkpoint-witness.md`](docs/checkpoint-witness.md)
- **Settlement design:** [`docs/settlement.md`](docs/settlement.md)
- **Security:** [`SECURITY.md`](SECURITY.md) — email [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject
- **Dirgha:** [github.com/Dirgha-AI/dirgha](https://github.com/Dirgha-AI/dirgha)

Apache-2.0.
