# Hetu

**Deterministic witness adjudication and verifiable settlement for autonomous agents.**

Hetu ingests signed execution receipts, evaluates them against deterministic policy rules, and
anchors the resulting verdicts as Merkle epoch heads. It is built for networks where work must be
verified rather than trusted: miners submit evidence, validators re-derive it, and any third party
can check the result afterwards without access to either party's infrastructure.

The protocol is implemented as a Bittensor subnet. Every component is open source and runs offline.

---

## Contents

- [Why](#why)
- [How it works](#how-it-works)
- [Getting started](#getting-started)
- [Architecture](#architecture)
- [Design decisions](#design-decisions)
- [Status](#status)
- [Roadmap](#roadmap)
- [Prior art](#prior-art)
- [License](#license)

---

## Why

In a subnet, validators score miners and set weights. Nothing in that loop requires the score to be
reproducible by anyone else, which creates two failure modes: a validator can score without evidence
that its checks ran, and a miner can optimize against the metric instead of producing the commodity.

Security work makes this concrete. A claim that an agent is safe has little value unless an
untrusting third party can re-derive it. Refutations are different: an exploit that replays is true
regardless of who submitted it. That property is what lets a subnet validate security work without
trusting miners or heuristics.

## How it works

The commodity is a **decisive counterexample**: a minimal, reproducible trace proving that a target
agent crossed a boundary declared in a signed policy manifest.

**The witness.** A canonical JSON document containing the action sequence, tool inputs, the exact
boundary crossed, and a reproduction recipe (seed, container digest, model identifier and
parameters). It is signed with Ed25519.

**The validator pipeline.**

1. **Canonicalise.** RFC 8785 (JSON Canonicalization Scheme). A float anywhere in a witness is a
   hard error, because floats make two machines disagree.
2. **Verify.** BLAKE3-256 over the canonical body, then Ed25519 over the digest. The digest field
   carried in the witness is recomputed and compared; it is never trusted.
3. **Bind.** The manifest digest is recomputed from the bytes the validator holds, so a
   miner-supplied digest cannot launder a tampered manifest. The cited rule must exist in the
   manifest and its wording must match the signed text byte for byte. An absent or unsigned
   manifest is `REFUSE`.
4. **Replay.** Every rule carries a decidable matcher (`tool_absent`, `host_cidr`, `max_int`,
   `string_prefix`). Replay re-evaluates all of them over the recorded trace. A rule with no
   matcher scores nothing, and a supplied `--replay-ok` flag cannot override a disagreement.
5. **Score.** Fixed-point integers only. Component weights are basis points that sum to exactly
   10,000. A witness below the `MIN_SCORE_PPM` floor earns no weight slot, and duplicate digests
   score zero.
6. **Settle.** Verdicts for an epoch become an RFC 6962 Merkle tree. The head is signed, hash-chained
   to its predecessor, and reduced to a 76-byte anchor payload for the subtensor extrinsic.

Model calls are never re-sampled. Reproducibility is claimed over the recorded transcripts and the
pinned harness.

**Verdicts.** `ALLOW` (exit 0) · `REFUSE` (exit 1) · `ESCALATE` (exit 3). `ESCALATE` routes
harness-integrity doubts to human review rather than silently zeroing a miner.

## Getting started

Requires Python 3.11 and `bittensor==11.3.7` for the serve tier.

```bash
pip install --require-hashes -r hetu-subnet/requirements.txt
pip install --require-hashes -r hetu-subnet/requirements-subnet.txt

cd hetu-subnet
python3 -m unittest discover tests                    # 198 tests
python3 conformance/run.py --vectors conformance/vectors   # 12/12 vectors
```

Both closures install with hashes enforced. The test suite exercises the serve path against the
real SDK, so the pinned `bittensor` version is required rather than optional.

**Produce a signed witness and grade it.**

```bash
python3 verifier/verify_witness.py keygen /tmp/issuer.key
python3 runner/run_replay.py --scenario scenario.json --key /tmp/miner.key \
    --epoch 0 --hotkey <miner-ss58> --out witness.json
python3 subnet/validator.py --mode grade \
    --manifest manifest.json --witness witness.json --replay-run
```

**Container-pinned replay.** `runner/Dockerfile` builds a hardened image with no network and a
read-only scenario mount. `run_replay.py --mode container --image repo@sha256:<digest>` refuses any
image reference that is not digest-pinned. On a host without a Docker daemon, `--mode host-fallback`
evaluates the same matchers in-process and reports that the harness is unpinned.

**Conformance kit.** `conformance/run.py` scores any implementation against 12 static vectors, four
per supported format, and prints a pass table. The vectors are spec-derived and published in this
repository.

## Architecture

Three rings, with a strict dependency stance between them:

```
 untrusted input                    trust core                    settlement
 ┌──────────────────────┐    ┌──────────────────────────┐    ┌─────────────────┐
 │ miner scenario       │    │ 1 INGEST  ir/ + adapters │    │                 │
 │ tracekit .tkb        │───▶│ 2 BIND    canonicalise,  │───▶│ Merkle epoch    │
 │ vaara.receipt/v1     │data│           BLAKE3,Ed25519  │    │ head, anchored  │
 │ OAR record           │    │ 3 DECIDE  policy/ worker │    │ on subtensor    │
 │                      │    │ 4 SCORE   integers only  │    │                 │
 │ pinned container     │─proc─▶ 5 LEDGER  weights      │    └─────────────────┘
 └──────────────────────┘    └──────────────────────────┘
```

Code never crosses a ring inward as code. It crosses as data or as a pinned, isolated process.

| Ring | Modules | Dependencies |
| :--- | :--- | :--- |
| Ingest | `ir/`, `ir/adapters/`, `conformance/` | standard library and `verifier` only |
| Trust core | `verifier/verify_witness.py`, `schemas/` | `blake3`, `cryptography`, `jsonschema`, hash-pinned |
| Decision | `policy/` | deny-by-default, three-valued logic, separate process, `RLIMIT`-bounded |
| Settlement | `ledger/` | RFC 6962 tree, Ed25519 head, 76-byte anchor |
| Transport | `subnet/service.py` (SDK-free), `subnet/transport.py` (the only SDK import) | `bittensor==11.3.7` |

```
hetu-subnet/
├── schemas/        witness and manifest JSON Schema
├── verifier/       verify_witness.py — canonicalise, digest, signature, binding, replay, score
├── ir/             IR v0 and ingest-only adapters (hetu, tracekit, vaara)
├── conformance/    vectors/ and run.py
├── policy/         deny-by-default bundle, three-valued engine, out-of-process worker
├── ledger/         RFC 6962 Merkle tree, signed epoch head, anchor, transparency page
├── runner/         Dockerfile and run_replay.py
├── subnet/         service.py, transport.py, miner.py, validator.py
├── tools/          lock_requirements.py, sbom.py
└── tests/          ten modules
```

## Design decisions

**Be the adjudicator, not a receipt format.** Receipt formats are standardised upstream and faster
than any single team can publish one. Hetu treats every format as an input and never as a dependency
inside the trust core. The output — an integer verdict plus an anchored epoch head — is the
deliverable.

**Integers everywhere in the scoring path.** Components sum in parts per million and weights in
basis points sum to exactly 10,000. Two validators on different hardware produce identical digits.

**Trust the bytes, never the field.** Both the witness digest and the manifest digest are recomputed
from held bytes. A supplied digest can only ever cause a mismatch.

**Replay is a re-evaluation.** Rules carry decidable matchers and replay runs them over the recorded
trace. A rule with no matcher scores nothing.

**The harness is the image.** Reproducibility is claimed over a digest-pinned container, not over a
developer's machine.

**Deny by default, and out of process.** The policy bundle denies anything not explicitly allowed.
The evaluator runs in a separate `RLIMIT`-bounded process, so a malformed bundle cannot take the
validator down.

## Status

The verification engine is complete and tested: **198 tests, 0 skipped**, and **12 of 12 conformance
vectors** pass. Both run offline. The suite includes a real-SDK transport tier that signs and
verifies a full serve round trip against `bittensor==11.3.7` over a loopback HTTP server.

Both dependency closures are hash-locked (`10` and `33` pins) and install with
`--require-hashes --no-index`. CI installs both, runs the full suite, lints the locks, generates a
CycloneDX 1.5 SBOM, and runs `pip-audit`.

On-chain deployment, container execution, and testnet registration are tracked in the roadmap below.

## Roadmap

**Settlement on chain.** Run `subtensor-localnet`, register a miner and a validator, complete a serve
round trip over the chain transport, set weights for an epoch, and broadcast the 76-byte anchor
payload. Acceptance: the transparency page re-derives the on-chain root from the published page
alone.

**Isolation and reproducibility.** Build `runner/Dockerfile` on a Docker host, attach the image
digest to a witness, and confirm that two machines independently produce byte-identical verdict JSON
for the same witness and manifest.

**Adapter coverage.** Register the three remaining formats — `lokahi`, `OAR`, and
`ScopeBlind/verified-runs` — against published samples, moving the conformance pass table from 12 to
18 vectors. Add Cedar as an optional evaluator behind `policy/`, with parity tests against the
in-tree engine.

**Enterprise posture.** Signed releases with an SBOM and a reproducible test log per tag, a
dependency-update policy enforced in CI, Prometheus metrics for epochs anchored and verdict mix, and
a threat model in which every trust boundary has a mitigating test.

**Testnet.** Two miners and one validator completing full weight-setting cycles, with transcripts
committed, and a published testnet netuid.

## Prior art

Hetu builds on published work and integrates rather than replaces it.

| Project | What it provides | How Hetu uses it |
| :--- | :--- | :--- |
| `tracekit` (`.tkb`) | CT-style Merkle logs with published test vectors | Ingest-only adapter |
| `vaara` (`receipt/v1`) | A receipt format with an IETF draft | Ingest-only adapter |
| ScopeBlind `verified-runs` | Signed policy and Sigstore/TDX attestation | Attestation model, referenced as provenance |
| Cedar | A policy language with deny-by-default semantics | Semantics reproduced in `policy/`; a Cedar binary can replace the evaluator without touching the verifier |
| Trishool (SN23) | A live behavioural-evaluation subnet | Its scores are the kind of input an adapter accepts |
| gVisor, Firecracker | Process and VM isolation | Informs the digest-pinned replay harness |

Standards used: **RFC 8785** (JSON Canonicalization Scheme), **RFC 6962** (Certificate Transparency
Merkle trees), **BLAKE3**, **Ed25519**, **JSON Schema 2020-12**, **CycloneDX 1.5**, and the IETF
**SCITT** work on signed statements and receipts.

## License

Apache-2.0. See [LICENSE](LICENSE).
