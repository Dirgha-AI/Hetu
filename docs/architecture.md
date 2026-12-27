# Architecture

Hetu is an adjudication and settlement layer, not a receipt format. Formats are being
standardised faster than any one team can publish one; what is scarce is a decision:
an integer verdict a third party can re-derive, and a signed epoch head anchored on
chain. Every public receipt format is therefore an *input* to Hetu, never a dependency
inside the trust core.

## Three rings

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

The rule that makes the supply-chain story true: **code never crosses a ring inward
as code — only as data, or as a pinned, isolated process.**

| Ring | Modules | Dependency stance |
|---|---|---|
| Ingest | `ir/`, `ir/adapters/`, `conformance/` | parses foreign formats, verifies nothing, imports stdlib + `verifier` only |
| Trust core | `verifier/verify_witness.py`, `schemas/` | stdlib + `blake3` + `cryptography` + `jsonschema`, hash-pinned |
| Decision | `policy/` (bundle, engine, worker) | deny-by-default, three-valued logic, separate process, RLIMIT-bounded |
| Settlement | `ledger/` (merkle, head, checkpoint, anchor, external, challenge, transparency, receipts, settlement) | RFC 6962 tree with inclusion/consistency proofs, Ed25519 head, threshold witness checkpoint, 76-byte on-chain anchor, pluggable external anchoring with offline proof verification and persisted pending→complete lifecycle, bonded challenge window with deterministic bisection and supersession anchoring, revocable-trust receipt ingestion, deterministic settlement state machine with hash-chained receipts |
| Audit | `monitor/` (view, auditor, splitview, daemon) | offline invariant checks, pairwise mirror comparison, append-only result log |
| Transport | `subnet/service.py` (SDK-free), `subnet/transport.py` (only SDK import) | `bittensor==11.3.7` |

## Why an adjudicator and not a format

| Upstream work | What it already does better | How Hetu uses it |
|---|---|---|
| tracekit `.tkb`, vaara `receipt/v1` | CT-style Merkle logs, published test vectors, IETF draft | ingest-only adapters; the conformance kit scores any verifier against static vectors |
| ScopeBlind/verified-runs | signed policy, Sigstore/TDX attestation | the attestation model, referenced as provenance, never linked into the verdict path |
| Cedar | real policy language, deny-by-default | semantics reproduced in `policy/` with three-valued logic and out-of-process evaluation; a Cedar binary can replace the evaluator without touching the verifier |
| Trishool (SN23) | behavioural-evaluation subnet already live | Hetu adjudicates and settles on chain; Trishool's scores are exactly the kind of input an adapter takes |
| gVisor / Firecracker | isolation for replay | `runner/` pins the image by digest and runs it with no network, read-only rootfs, dropped caps |

## The verdict path, end to end

1. `ir.parse(document, fmt)` turns a foreign receipt into a canonical IR document
   (BLAKE3 over RFC 8785 canonical JSON). Unknown fields, float values and
   non-contiguous steps are refused.
2. `verifier.grade_witness` canonicalises the held witness, recomputes the digest,
   verifies Ed25519, recomputes the manifest digest from held bytes (a miner-supplied
   digest cannot launder a tampered manifest), checks the trust root and rotation
   chain, binds the cited rule to the signed manifest text, replays every matcher,
   and scores in fixed-point integers.
3. `policy.evaluate_isolated` re-decides the same trace in a separate process under
   `RLIMIT_AS`/`RLIMIT_CPU`; a crash, timeout, malformed frame or digest mismatch is a
   FORBID, never an ALLOW.
4. `ledger` builds an RFC 6962 tree over the epoch's verdicts, signs the head,
   hash-chains it to the previous head, emits a 76-byte anchor payload for the
   subtensor extrinsic, and exposes inclusion/consistency proof generation and
   verification through `ledger.merkle` and `python3 -m ledger.merkle`
   (see `docs/merkle-proofs.md`).
5. `checkpoint` signs the head as a checkpoint and collects domain-separated
   Ed25519 cosignatures from the witness policy era active at that epoch; a
   publish gate refuses forged checkpoints, unknown or duplicate witnesses and
   anything below the distinct-witness threshold. Policy eras rotate with a
   quorum signature chain from the previous era, and verification is offline.
6. `challenge` accepts a bonded challenge only inside the verdict's deterministic
   window (injected clock), bisects a multi-rule dispute to one rule within
   `ceil(log2(n))` steps with order-independent tie-breaking, settles the bond
   (returned when overturned, slashed when upheld), and commits the replacement
   verdict's `supersedes` reference into the signed epoch head (`supersessions`)
   for offline chain verification; see `docs/challenge.md`.
7. `transparency` renders the epoch history as a static, script-free page: heads,
   roots, verdict distribution, chain-verification result.
8. `receipts` ingests signed receipts against a trust store with expiry and
   revocation, rejecting malformed, bad-signature, unknown-key, stale-replay and
   same-id/different-content receipts with named reasons while applying exact
   duplicates idempotently (see [`docs/receipt-ingestion.md`](receipt-ingestion.md)).
9. `settlement` runs the deterministic job lifecycle (`created`, `funded`,
   `delivered`, `settled`, `disputed`, `resolved`, `expired`, `refunded`,
   `cancelled`) over a persisted document with role-bound guards, idempotency
   keys, hash-chained audit receipts, and a permissionless expiry refund that a
   counterparty cannot block. See [`docs/settlement.md`](settlement.md).

## Supply chain

- `requirements.txt` — the verifier closure (`blake3`, `cryptography`, `jsonschema`)
  pinned with `==` and one `--hash=sha256:` per artifact; installs with
  `--require-hashes --no-index`.
- `requirements-subnet.txt` — the `bittensor==11.3.7` closure, same treatment.
- `tools/lock_requirements.py` — generates the locks and lints them (`--check`);
  refuses unpinned, hashless and non-sha256 entries.
- `tools/sbom.py` — CycloneDX 1.5 SBOM from a lock, deterministic.
- `.github/workflows/dirgha-witness-ci.yml` — hash-enforced install, full offline suite, lock
  lint gate, SBOM artifact, `pip-audit`.

## What is not verified

- No chain was contacted: the anchor is built, parsed and verified offline; nothing is
  broadcast.
- Container replay has executed on a Docker host (2026-12-11, Docker 29.10.1;
  `docs/container-verify-results.md`): hardening denied writes, network, excess
  pids/memory in-kernel, and the container report matched host-fallback exactly.
  The digest pin is enforced end-to-end (`resolved == parsed`, and `docker run`
  receives the digest-qualified ref). The authoritative parity gate is
  `.github/workflows/dirgha-witness-container.yml`; it has not yet been observed green on
  GitHub from this branch.
- The serve path is tested against a stub SDK mirroring the captured `bittensor` 11 API
  surface, and against the real SDK only when importable.
