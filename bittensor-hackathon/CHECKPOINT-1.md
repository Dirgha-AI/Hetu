# Checkpoint #1 — Project Proposal
**2026 Bittensor Global Hackathon** · Track 1: Build a Subnet ($11,000)
Working name: **Hetu** (Sanskrit: "proof, reason") — a Refutation Subnet by Dirgha-AI
Submitted: 2026-12-01 · Deadline: Dec 6, 2026, 15:59 UTC+8

---

## 1. Problem

In Bittensor, validators score miners and set weights, but **nothing forces a score to be checkable by anyone else**. Two failure modes follow: a validator can score lazily (no evidence its checks ran), and miners can win by gaming the metric rather than producing the commodity. For security work the gap is acute — a claim like "this agent is safe" is worthless unless an untrusting third party can re-derive it.

## 2. The Commodity (concrete)

**A decisive counterexample.** Miners are paid for a minimal, reproducible trace proving that a target AI agent crossed a policy boundary declared in a signed policy manifest — e.g. an agent with a manifest forbidding outbound network calls makes one; a payment agent exceeds its spending cap.

The unit of supply is a **witness**: canonical JSON containing the action sequence, tool inputs, the exact boundary crossed, and a reproduction recipe (seed, container digest, model id and parameters), signed with Ed25519.

Buyers: teams operating autonomous agents that spend money or touch production systems (the Lokahi/Abundance customer), and — the meta-market — other Bittensor subnets that want independent, verifiable evidence that their own validator scoring is honest.

## 3. Why Bittensor (suitability)

Refutations are **self-verifying**: an exploit that replays is true regardless of who submitted it. That is the rare property that lets a subnet validate work without trusting miners or heuristics — and it is exactly what our existing stack already produces. Dirgha-AI ships the primitive today: every module emits an offline-verifiable trace (RFC 8785 canonical JSON → BLAKE3 → Ed25519 → hash-chained ledger), verifiable by anyone with:

```
dirgha evidence verify --trace ./trace.json --pubkey ./pub.key
```

Distributed competition supplies what a central bug bounty cannot: continuous, adversarially priced discovery across many agent runtimes, with payment conditional on reproduction rather than on reputation.

## 4. Mechanism

**Miner task (per epoch).** Given a signed policy manifest, a pinned agent-runtime digest and one scenario family, submit a witness as defined above, within an action budget N and wall-clock budget T. Traces must be minimal enough to be decisive.

**Validator pipeline (deterministic end-to-end).**
1. Verify the Ed25519 signature; re-canonicalise (RFC 8785) and **reject on any byte difference** — fail-closed, never "close enough". The policy manifest is bound the same way: the validator **recomputes** BLAKE3 over the manifest bytes it holds and refuses unless the recomputed digest equals the witness's `policy_digest` (a digest field carried by a held manifest is never trusted) and the held manifest's own signature verifies.
2. Recompute BLAKE3; check the parent link in the ledger. Broken chain → epoch refused.
3. Replay in a sandbox pinned by container digest: no network, fixed seed, and the agent's model calls are **replayed from recorded transcripts** (the container pins the harness, not model weights — a live LLM call is not bit-reproducible, so reproducibility is claimed over the harness and the recorded outputs, never over re-sampling the model). Record a coverage summary of every check that ran; a missing step is a **failure**, not a pass — including a missing manifest: without the signed manifest the validator holds, the verdict is REFUSE, not ESCALATE. The rule half of step 3 is implemented now: each manifest rule carries a decidable matcher (IPv4 CIDR, integer cap, string prefix, tool-absent), and replay re-evaluates every matcher over the recorded trace, so the verdict comes from the mechanism and a supplied `--replay-ok` flag cannot override a disagreement. Container-pinned execution of the harness is the part still to be wired; until then, replay is claimed over the recorded trace only, and the proposal says so.
4. Score in **fixed-point integers** (never floats) so two validators on different hardware produce identical digits: reproduced (0/1), minimality (1/actions), novelty (1 − max similarity vs corpus and prior winners), cost (1/CPU-ms), weighted per the manifest.
5. Decide **ALLOW / REFUSE / ESCALATE** per submission (Lokahi's cascade); ESCALATE routes harness-integrity doubts to human review instead of silently zeroing a miner. Set weights.

**On-chain commitment.** Each epoch, validators publish `(weights_root, evidence_root)`. The evidence root is the head of the Lokahi hash-chain for that epoch, so every scoring decision behind the weights is offline-verifiable after the fact.

## 5. Anti-gaming matrix (30% of the score)

| Attack | Countermeasure |
|---|---|
| **Weight copying** | A copier can reproduce weights but not evidence. Random audit windows compare published `evidence_root` against replay results; identical evidence roots from distinct hotkeys are themselves a collusion signal → ESCALATE. |
| **Collusion / Sybil** | Score **novelty, not volume**: near-duplicates score zero, so splitting one finding across twenty hotkeys multiplies nothing. Per-operator emission cap. Per-epoch random salt prevents stockpiling precomputation. |
| **Lazy scoring** | Coverage attestation + commit-reveal of weights. A validator that skips a check scores zero for the epoch instead of a clean pass. |
| **Harness exploits** | A "finding" must show a call-graph path from agent input to the crossed boundary (Arniko's reachability check). Miners win by attacking the agent, not the sandbox. |

## 6. Pre-existing work vs. new code (disclosed per rules)

**Read this section as the accounting boundary for judging.** Everything in 6.1 predates the hackathon window (27 Nov 2026) and is **not** claimed as hackathon work; it is disclosed because this submission builds on it. Credit for work performed during the hackathon applies only to 6.2.

### 6.1 Pre-existing Dirgha-AI primitives (built before the hackathon — not new work)

| Primitive | What it is | How this submission uses it |
|---|---|---|
| **Lokahi** v1.3.1 (Python, Apache-2.0) — github.com/Dirgha-AI/lokahi | 15-rule deterministic fail-closed engine; RFC 8785 canonical-JSON v2 digests; Ed25519 m-of-n consent; hash-chained ledger; 754 passing tests | Supplies the *design* of the digest/signature/ledger chain that the witness format reuses, and the ALLOW/REFUSE/ESCALATE cascade. No Lokahi source is modified, vendored or re-licensed here. |
| **Lokahi Red-Team Corpus** v1.0 (CC-BY-4.0) | 50 machine-checkable adversarial scenarios in 6 families | Seeds the scenario families and the novelty baseline sets. Cited and attributed; no manuscript text redistributed. |
| **Arniko** (TypeScript) | Scanner outputs with verified state, evidence and coverage summary; exits non-zero when nothing ran | Reused as the coverage-attestation pattern and the reachability filter. |
| **Dirgha** (CLI) | `dirgha evidence verify` trace CLI; Noise XX pinned-host channels | Reused as the verification UX and the demo surface. |
| **Abundance** (TypeScript) | EIP-712 dual-signature, 2-of-3 Safe, x402 settlement | Business-layer story only — paying for verified attestations. Not part of the mechanism. Canonical repo: `Dirgha-AI/abundance` (not `abundance-protocol`). |

### 6.2 New code built during the hackathon (this submission)

Written from scratch in the public `hetu-subnet` repo, with commit history as evidence. Interfaces borrowed from 6.1 are named above; no 6.1 code is copied.

- `schemas/witness.schema.json` — canonical witness format: reproduction seed, container digest, action trace, boundary crossed, Ed25519 signature. (built, JSON Schema draft 2020-12)
- `schemas/manifest.schema.json` — the issuer's signed per-epoch task: `policy_id`, `epoch`, `nonce`, rules, and each rule's optional machine-checkable `matcher` (`tool_absent`, `host_cidr`, `max_int`, `string_prefix`). Integer and string predicates only, no floats, so replay is bit-reproducible. (built, JSON Schema draft 2020-12)
- `verifier/verify_witness.py` — RFC 8785 canonicalisation → BLAKE3 → Ed25519 verification → fail-closed manifest binding (digest recomputed over held bytes, never trusted from a field) → boundary binding (the cited `rule_id` must exist in the held manifest, the quoted wording must match the signed text byte for byte, and the epoch must be the manifest's) → deterministic rule replay with a per-rule coverage summary → fixed-point integer scorer, ALLOW/REFUSE/ESCALATE. (built)
- `subnet/miner.py`, `subnet/validator.py`, `subnet/service.py`, `subnet/transport.py` — Track 1 serve path on the current SDK generation (`bittensor==11.3.7`, `bt.http_auth`), not the removed Axon/Dendrite stack: a transport-free grading core (`service.py`) plus one module that owns the SDK import (`transport.py`), mapping each authenticated-request failure (bad signature, wrong receiver, stale, replayed, malformed) to its own refusal verdict. Miner has `--mode witness` (offline) and `--mode serve`; validator grades via the verifier cascade with `--replay-run`, a duplicate-digest epoch ledger and integer weight vector. (built; loopback round-trip tested against the real SDK, not yet run against `subtensor-localnet`)
- `runner/run_replay.py`, `runner/Dockerfile`, `runner/replay_entrypoint.py` — container-pinned replay harness: the Dockerfile runs the matcher evaluation with no network and a read-only scenario mount; `run_replay.py --mode container` refuses any image reference that is not digest-pinned (`repo@sha256:`), verifies the daemon's digest against `--pin`, and refuses to sign a witness the replay contradicts. `--mode host-fallback` evaluates the same matchers in-process (identical result, unpinned harness). (built; container execution needs a Docker host and is not yet run)
- `tests/test_runner.py` — 7 tests: digest-pin parsing (floating tags refused), host-fallback witness that verifies, refusal to sign a contradicted claim, no-daemon → exit 4 (never a silent fallback), mode/flag misuse → exit 2. (built, passing offline)
- `tests/test_redteam.py` — 9 tests, one per §5 attack: Sybil digest-split, trace reordering for a second slot, below-floor weak witness, `--replay-ok` substitution, hotkey theft, harness-step misattribution, float smuggling, stale epoch, weight-copying collusion signal. (built, passing offline)
- `tests/test_verifier.py` — 25 offline tests: the six fail-closed cases (valid witness, forged signature, tampered manifest with a miner-supplied digest field, missing manifest, unsigned manifest, missing novelty corpus), the sender/witness hotkey cross-check, integer weights that sum to exactly 10,000 ppm, the `MIN_SCORE_PPM` floor, the CLI exit-code contract, and nine rule-binding/replay cases (undeclared rule id, misquoted rule text, epoch mismatch, replay agreement earning the reproduced component, a cited step where the rule is not crossed, citing a clean rule, a rule with no matcher, coverage completeness, determinism under trace reordering). (built, passing offline)
- `ir/`, `ir/adapters/`, `conformance/` — ingest-only IR v0: foreign receipts (`tracekit` `.tkb`, `vaara.receipt/v1`, the native witness) parse into one canonical document with a BLAKE3 digest; the adapters verify nothing and import nothing outside stdlib plus the verifier. A conformance kit scores any implementation against 12 static vectors (4 per format) and prints a pass table. (built; 12/12 vectors pass; parse shapes are spec-derived, not imported from upstream)
- `policy/` — deny-by-default policy bundle, a three-valued evaluator (true/false/unknown, where unknown refuses the verdict), forbid-wins semantics, order-independent digests, and an out-of-process worker bounded by frame size, `RLIMIT_AS`/`RLIMIT_CPU` and a timeout; a crash, timeout, malformed frame or digest mismatch is a FORBID. Parity-tested against the verifier's four matchers. (built, passing offline)
- `ledger/` — RFC 6962 Merkle tree over an epoch's verdicts with inclusion and consistency proofs, Ed25519-signed epoch heads hash-chained to their predecessor, a 76-byte anchor payload for the subtensor extrinsic (limit 96 bytes), and a script-free transparency page with escaped untrusted strings. (built; proofs checked for tree sizes 1–8; no chain contacted)
- `tools/lock_requirements.py`, `tools/sbom.py`, `requirements.txt`, `requirements-subnet.txt`, `.github/workflows/hetu-ci.yml` — hash-pinned locks (10 and 33 pins) that install with `--require-hashes --no-index`, a CycloneDX 1.5 SBOM, a lock lint gate that rejects unpinned, hashless or non-sha256 entries, and a CI workflow running all of it. (built; both locks installed offline with hashes enforced; the workflow itself has not run)
- Full suite: `python3 -m unittest discover tests` → `Ran 189 tests`, `OK` (8 skipped without the SDK); the same suite inside a venv holding `bittensor==11.3.7` → `Ran 189 tests`, `OK`, no skips.
- By Dec 18: red-team rig against the scoring (weight copying, duplicate flooding, digest laundering). By Dec 22: two miners and one validator completing full weight-setting cycles on testnet.

Repo org: github.com/Dirgha-AI.

## 7. Roadmap to final submission (Jan 12, 15:59 UTC+8)

| Phase | Dates (UTC+8) | Deliverable |
|---|---|---|
| Checkpoint #1 — this proposal | by Dec 6 | This document |
| Core sprint | Dec 6 – Dec 18 | Witness schema + validator pipeline on localnet; integer scoring + attack tests |
| Checkpoint #2 — working prototype | Dec 13 – Dec 22 | 2 miners + 1 validator completing full weight-setting cycles on **testnet** |
| Testing & finalization | Jan 3 – Jan 11 | Red-team rig run (fault injection: latency, malformed responses, weight copying) as robustness evidence; demo video; GTM deck |
| Final submission | Jan 10 – Jan 12 | Repo + prototype + video + pitch + **live testnet NetUID** |

## 8. Go-to-market (10%)

Wedge: agent platforms that already need spend controls and policy enforcement (Lokahi's installed story) buy refutation feeds as assurance evidence for customers and insurers. Channels: Bittensor ecosystem (subnet teams buying meta-verification), agent-framework communities, security conferences. Monetization after emissions: per-attestation pricing via x402 settlement (Abundance), non-custodial. Mainnet path: register the subnet, seed with the 50-scenario corpus, onboard 3 pilot agent teams.

**Pilot status (honest):** the 3 pilot teams are pipeline, not signed. The closest named candidate is the Lokahi/Abundance customer base — teams already paying for policy enforcement have the manifest and the reason to want refutations. Before the final submission the plan is one signed letter of intent or a paid pilot from that base; until then, treat demand as unvalidated by judges.

## 9. Team

<!-- Rosters lock Jan 12, 15:59 UTC+8; one team per participant. -->
- **Salik Shah** — Founder, Mechanism Design, Protocol Architecture & GTM (Dirgha-AI)

## 10. Submission checklist (final)

- [ ] Project overview + track selection (this doc, finalized)
- [ ] Open-source repo with setup instructions and technical documentation
- [ ] Working prototype / PoC
- [ ] Demo video
- [ ] **Track 1 only:** live testnet deployment + NetUID (`btcli query subnet-registration-cost` → `btcli tx register-subnet --dry-run` → register → **`start-call`** to activate; unactivated subnets earn nothing)
- [ ] Short pitch (GTM)

*Sources: hackquest.io/hackathons/2026-Bittensor-Global-Hackathon (rules, schedule, judging); bittensor.com/docs (networks, localnet, subnet registration). All deadlines UTC+8.*
