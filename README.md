# Hetu

**Deterministic witness adjudication and verifiable settlement for autonomous agents.**

Hetu ingests signed execution receipts, evaluates them against deterministic policy
rules, and anchors cryptographic verdicts as on-chain Merkle epoch heads. Built as an
open-source protocol with a native Bittensor subnet (`subnet/`), Hetu turns local agent
audit logs into independently verifiable proof.

## Where Hetu Fits in the Dirgha Stack

Hetu is the adjudication and settlement layer of the [Dirgha AI](https://dirgha.ai)
verification stack:

| Layer | Role | Output |
| :--- | :--- | :--- |
| **[Arniko](https://github.com/Dirgha-AI/arniko)** | Static code, IaC, container, and supply-chain verification | Pre-deploy SBOMs & compliance proofs |
| **LOKAHI** *(in Arniko)* | Runtime safety firewall for MCP tools & robotics controllers | Signed receipts & RFC 8785 audit traces |
| **Hetu** *(this repo)* | Independent witness adjudication & settlement | Deterministic verdicts & on-chain Merkle roots |

Hetu is format-agnostic by design and treats every upstream receipt format as an
*input*, never a dependency inside the trust core. Three adapters are registered today
— `hetu` (the native witness), `tracekit` (`.tkb`), `vaara` (`receipt/v1`) — all
normalised into one internal IR before adjudication. Lokahi, OAR and
`ScopeBlind/verified-runs` receipts are mapped in the
[architecture](bittensor-hackathon/ARCHITECTURE.md) and plug in with a single
`ir.ingest.register(fmt, detect, parse)` call; they are not yet in the registry, and
this README does not claim otherwise.

## Core Capabilities

* **Format-Agnostic Ingestion:** Normalizes signed execution traces into a canonical
  Intermediate Representation (IR).
* **Deterministic Adjudication:** Evaluates normalized witnesses against strict policy
  rules with zero LLM nondeterminism in the verdict path.
* **Verifiable Settlement:** Batches adjudicated verdicts into Merkle epoch heads
  anchored on-chain for third-party verification.
* **Bittensor Subnet (`subnet/`):** Decentralized miner/validator network for
  distributed witness verification and consensus scoring.

## Status

The verification engine is complete — **196 tests, 0 skipped, 0 failed** across 10
modules, all offline. That includes the real-SDK transport tier, which signs and
verifies a full serve round trip against `bittensor==11.3.7` over a loopback HTTP
server; a missing or wrong SDK version fails it loudly instead of skipping. Not yet
run: a live `subtensor-localnet` round trip (no chain in this environment); see
[the progress report](bittensor-hackathon/PROGRESS.md).

## Why this can't be gamed

Every link is fail-closed, and scoring uses integers only — no floats anywhere, so two
validators on different machines produce identical digits:

1. **Canonicalise** — RFC 8785; any float in a witness is a hard error.
2. **Digest + signature** — BLAKE3-256, then Ed25519; the digest field in the witness
   is compared against a recomputed one, never trusted.
3. **Manifest binding** — the validator recomputes the held manifest's digest; a
   missing or unsigned manifest is REFUSE, not ESCALATE.
4. **Boundary binding** — the cited rule must exist in the held manifest, and its
   wording must match the signed text byte for byte.
5. **Rule replay** — each rule carries a decidable matcher (`tool_absent`, `host_cidr`,
   `max_int`, `string_prefix`); replay re-evaluates all of them over the recorded
   trace, and a rule with no matcher scores nothing.
6. **Integer score** — components sum in ppm, weights in bps sum to exactly 10,000, and
   below the `MIN_SCORE_PPM` floor a witness earns no weight slot.

Model calls are never re-sampled: reproducibility is claimed over the recorded
transcripts and the pinned harness, never over a live model.

## Layout

```
hetu-subnet/
├── schemas/        witness + manifest JSON Schema (with trust/rotation block)
├── verifier/       verify_witness.py — canonicalise → digest → signature → binding → replay → score
├── ir/             IR v0 + ingest-only adapters (hetu, tracekit, vaara)
├── conformance/    vectors/ + run.py — pass table any implementation can be scored against
├── policy/         deny-by-default bundle, three-valued engine, out-of-process worker
├── ledger/         RFC 6962 merkle, signed epoch head, 76-byte anchor, transparency page
├── runner/         Dockerfile + run_replay.py — digest-pinned, hardened replay harness
├── subnet/         service.py (SDK-free core), transport.py (bittensor 11), miner, validator
├── tools/          lock_requirements.py, sbom.py
└── tests/          10 modules, 196 tests, all offline
```

## Run it

```bash
pip install --require-hashes -r hetu-subnet/requirements.txt          # blake3, cryptography, jsonschema
pip install --require-hashes -r hetu-subnet/requirements-subnet.txt   # bittensor==11.3.7, for the serve tier

cd hetu-subnet
python3 -m unittest discover tests                              # 196 tests, 0 skipped
python3 conformance/run.py --vectors conformance/vectors        # 12/12 vectors
```

Both closures are required, in that order: the suite runs the real-SDK serve tier, so
without `bittensor==11.3.7` those tests fail with the pinned requirement named rather
than skipping. CI installs both under `--require-hashes` and fails the build if any
test reports skipped.

Produce a signed witness and grade it (end-to-end, no chain):

```bash
python3 verifier/verify_witness.py keygen /tmp/issuer.key
python3 runner/run_replay.py --scenario scenario.json --key /tmp/miner.key \
    --epoch 0 --hotkey <miner-ss58> --out witness.json
python3 subnet/validator.py --mode grade \
    --manifest manifest.json --witness witness.json --replay-run
```

Exit codes: `0` ALLOW, `1` REFUSE, `3` ESCALATE. `--replay-run` derives the replay
result from the manifest's matchers, overriding any `--replay-ok`.

### Container-pinned replay (production path)

The harness is the image. `runner/Dockerfile` builds it with no network and a read-only
scenario mount; `run_replay.py --mode container --image repo@sha256:<digest>` refuses
any reference that is not digest-pinned. On a machine without a Docker daemon,
`--mode host-fallback` evaluates the same matchers in-process (identical result,
unpinned harness) and says so.

## Rollback

The serve transport is additive: `subnet/transport.py` and `subnet/service.py` are
imported only by the `--mode serve` paths of `subnet/miner.py:42` and
`subnet/validator.py:41`, so every earlier entry point (witness build, grade, replay) is
untouched by it.

1. **Code** — `git revert <sha>` of the change. The suite is the gate: it must return to
   green (`python3 -m unittest discover tests`, 196 tests).
2. **Image** — `runner/Dockerfile` images are consumed by digest only, so the rollback
   target is the previously pinned digest; the new digest stays in the registry,
   unreferenced.
3. **Dependencies** — both closures are hash-locked and versioned in git
   (`requirements.txt`, `requirements-subnet.txt`); the revert restores the previous
   pin atomically.
4. **Data** — no schema migration and no destructive write, so there is nothing to
   unwind; epochs already anchored stay anchored, and a reverted validator simply stops
   publishing new epoch heads.

## Design docs

- [Architecture](bittensor-hackathon/ARCHITECTURE.md) — the three rings, what is
  ingested versus trusted, and how upstream projects plug in.
- [Checkpoint #1 proposal](bittensor-hackathon/CHECKPOINT-1.md) — mechanism,
  anti-gaming matrix, roadmap, pre-existing-work disclosure.
- [Progress report](bittensor-hackathon/PROGRESS.md) — what is verified, what is not,
  and what is left before each checkpoint.
- [Development backlog](TODO.md) — the ordered, check-gated list of what comes next.
- [Build trace](TRACE.md) — how this repository was built: the request sequence,
  decisions taken, defects found and fixed, and the checks behind every claim above.

## Pre-existing work (disclosure)

Built by Dirgha-AI before the hackathon and reused as primitives, not copied into this
repo: Lokahi v1.3.1 (the 15-rule fail-closed engine), the Lokahi Red-Team Corpus v1.0,
Arniko (reachability), Dirgha CLI, Abundance. Everything in `hetu-subnet/` is new
hackathon code. See §6 of the proposal for the per-component mapping.

## License

Apache-2.0 — see [LICENSE](LICENSE).
