<p align="center">
  <img src="assets/banner.svg" alt="Hetu: Deterministic, offline-verifiable witness adjudication">
</p>

<div align="center">

# Hetu

**Deterministic, offline-verifiable auditing for AI agents.**
*Work becomes evidence, not trust.*

Verifies signed, minimal counterexamples (**witnesses**) proving that an AI agent crossed a rule
declared in a signed policy manifest. Every check is deterministic and re-derivable offline: any two
machines verifying the same witness and manifest produce identical integer scores and an RFC 6962
Merkle epoch head.

`Apache-2.0` · [CI](https://github.com/Dirgha-AI/Hetu/actions) · `runs offline`

**Status:** core verification engine, conformance kit, and transport tier. For current test and conformance results, see [CI](https://github.com/Dirgha-AI/Hetu/actions) and [`docs/architecture.md`](docs/architecture.md).

</div>

---

## How It Works

A **witness** (`action`, `boundary`, `reproduction`, `signature`) is canonical JSON (RFC 8785),
digested with BLAKE3-256 and signed with Ed25519. Verification runs a strict six-step fail-closed
pipeline:

1. **Canonicalise (RFC 8785):** floating-point numbers anywhere in a witness are a hard error.
2. **Verify:** recompute BLAKE3-256 over the canonical body and verify Ed25519 over the digest. The
   carried digest field is never trusted.
3. **Bind:** recompute the manifest digest from the verifier's held bytes, so a supplied digest cannot
   launder a tampered manifest. The cited rule must exist and match the signed wording byte for byte.
   A missing or unsigned manifest maps to `REFUSE`.
4. **Replay:** re-evaluate every decidable rule matcher (`tool_absent`, `host_cidr`, `max_int`,
   `string_prefix`) over the recorded trace. A rule without a matcher scores zero, and `--replay-ok`
   cannot override a disagreement.
5. **Score:** fixed-point integers only. Component scores sum in parts per million (ppm); epoch
   weights are allocated by largest-remainder and sum to exactly `10,000` basis points. A witness
   below `MIN_SCORE_PPM` earns no slot; duplicate digests score zero.
6. **Anchor:** batch epoch verdicts into an RFC 6962 Merkle tree, sign and hash-chain the epoch head,
   and emit a **76-byte anchor payload** alongside a script-free transparency page that re-derives the
   root from published data.

**Verdicts:** `ALLOW` (exit `0`) · `REFUSE` (exit `1`) · `ESCALATE` (exit `3`).

Model calls are never re-sampled; reproducibility is claimed strictly over recorded transcripts and
the digest-pinned harness.

---

## Architecture

Three rings with a strict dependency boundary: **code never crosses a ring inward as code — only as
data, or as a pinned, isolated process.**

```
 untrusted input                    trust core                    settlement
 ┌──────────────────────┐    ┌──────────────────────────┐    ┌─────────────────┐
 │ witness / scenario   │    │ 1 INGEST  ir/ + adapters │    │                 │
 │ tracekit .tkb        │───▶│ 2 BIND    canonicalise,  │───▶│ RFC 6962 Merkle │
 │ vaara.receipt/v1     │data│           BLAKE3,Ed25519 │    │ epoch head +    │
 │ OAR record           │    │ 3 DECIDE  policy/ worker │    │ 76-byte anchor  │
 │                      │    │ 4 SCORE   integers only  │    │                 │
 │ pinned container     │─proc─▶ 5 LEDGER  weights      │    └─────────────────┘
 └──────────────────────┘    └──────────────────────────┘
```

### Repository layout

```
hetu-subnet/
├── schemas/        witness + manifest JSON Schema (2020-12)
├── verifier/       verify_witness.py — canonicalise, digest, signature, binding, replay, score
├── ir/             IR v0 and ingest-only adapters (hetu, tracekit, vaara)
├── conformance/    vectors/ + run.py — conformance pass table across receipt formats
├── policy/         deny-by-default bundle, three-valued engine, RLIMIT-bounded worker
├── ledger/         RFC 6962 Merkle tree, signed epoch head, 76-byte anchor, transparency page
├── runner/         Dockerfile + run_replay.py — digest-pinned, hardened replay harness
├── subnet/         service.py (SDK-free), transport.py (bittensor==11.3.7), miner, validator
├── tools/          lock_requirements.py, sbom.py
└── tests/          10 test modules (current results in CI)
```

For the design rationale — the three rings, the comparison against upstream projects, and the
supply-chain stance — see [`docs/architecture.md`](docs/architecture.md).

---

## Quick Verification

```bash
# Full test suite (includes the loopback transport tier)
python3 -m unittest discover tests

# Conformance vectors (hetu, tracekit, vaara)
python3 conformance/run.py --vectors conformance/vectors

# Hash-pinned dependency lock check (10 + 33 pins)
python3 tools/lock_requirements.py --check
```

---

## Current Status & Next Steps

**Implemented for offline verification.** The verifier cascade; IR v0 and three adapters (`hetu`, `tracekit`, `vaara`,
conformance vectors); the deny-by-default out-of-process policy worker; the RFC 6962 ledger with a
76-byte anchor and transparency page; the SDK-free service layer; a `bittensor==11.3.7`
(`bt.http_auth`) loopback transport; and the unit and integration test suite (current results in CI).

**Next.** On-chain settlement (`subtensor-localnet` and testnet), digest-pinned container replay,
three additional format adapters (`lokahi`, `OAR`, `ScopeBlind/verified-runs`, extending conformance coverage), and signed releases with CycloneDX SBOMs.

---

## Prior Art

| Project | What it provides | How Hetu uses it |
| :--- | :--- | :--- |
| `tracekit` (`.tkb`) | CT-style Merkle logs with published test vectors | ingest-only adapter |
| `vaara` (`receipt/v1`) | a receipt format with an IETF draft | ingest-only adapter |
| ScopeBlind `verified-runs` | signed policy and Sigstore/TDX attestation | attestation model, referenced as provenance |
| Cedar | a policy language with deny-by-default semantics | semantics reproduced in `policy/`; a Cedar binary can replace the evaluator without touching the verifier |
| Trishool (SN23) | a live behavioural-evaluation subnet | its scores are the kind of input an adapter accepts |
| gVisor, Firecracker | process and VM isolation | informs the digest-pinned replay harness |

Standards: **RFC 8785** (JCS), **RFC 6962** (Certificate Transparency), **BLAKE3**, **Ed25519**,
**JSON Schema 2020-12**, **CycloneDX 1.5**, and the IETF **SCITT** work on signed statements and
receipts.

---

## Provenance & Pre-Existing Work

Hetu is a standalone codebase under `hetu-subnet/`, built from scratch starting **27 Nov 2026**. It
draws architectural patterns from earlier Dirgha-AI open-source projects, which are disclosed here and
**not** claimed as new work in this repository:

| Pre-existing project | Role in Hetu |
| :--- | :--- |
| **Lokahi** v1.3.1 (Python, Apache-2.0) | informed the digest/signature/ledger chain and the `ALLOW`/`REFUSE`/`ESCALATE` design; no source is copied or vendored |
| **Lokahi Red-Team Corpus** v1.0 (CC-BY-4.0) | cited baseline for scenario families and novelty scoring |
| **Arniko** (TypeScript) | informed the coverage-attestation pattern |
| **Dirgha CLI / Dirgha Code** | reference verification UX and ecosystem distribution surface |
| **Abundance** (TypeScript) | business-layer reference only |

---

## How it fits the Dirgha suite

Hetu is the verifiable adjudication layer in the Dirgha spine (Open → Verifiable → Payable → Deployable): signed witnesses are checked deterministically and offline, so agent policy violations become evidence rather than trust. Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

## License

Apache-2.0 — see [LICENSE](LICENSE).

---

<div align=\"center\">

[Website](https://dirgha.ai) · [GitHub](https://github.com/Dirgha-AI) · [X](https://x.com/salik) · [Sponsor](https://github.com/sponsors/Dirgha-AI) · [Contact](mailto:hello@dirgha.ai)

<sub>Dirgha builds open runtime, security, and payment infrastructure for enterprise agents and robots.</sub>

</div>
