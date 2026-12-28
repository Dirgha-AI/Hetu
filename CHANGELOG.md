# Changelog
All notable changes to Hetu are recorded here. Entries are newest first.

## Unreleased

### Added
- **Drift gate workflow.** `.github/workflows/drift-gate.yml` calls the org-wide reusable gate (`Dirgha-AI/.github/.github/workflows/drift-gate.yml@main`) on every pull request and push to `main`; it fails on version, manifest, naming and doc drift for this repository.

### Security
- **GitHub Actions pinned to commit SHAs.** Every `uses:` in `.github/workflows/dirgha-witness-ci.yml` and `.github/workflows/release.yml` is pinned to a full 40-hex commit SHA (9 references, including `pypa/gh-action-pypi-publish`). Regression test: `hetu-subnet/tests/test_workflow_pins.py`.

### Changed
- **Parchment banner removed.** `assets/banner.png` and the README image line added in #13 are removed.

- **Repository frozen; witness module moved to Lokahi (28 December 2026).**
  Dirgha Witness is now the internal package `lokahi.witness` in
  [Dirgha-AI/lokahi](https://github.com/Dirgha-AI/lokahi) (source:
  `tools/witness/`), shipped in the same wheel, CI run and release commit as
  the rest of Lokahi. This repository is a read-only historical record; the
  README points to the new home and the migration table. Wire formats
  (`hetu-witness/1`, `hetu-policy/1`, `hetu-receipt/1`, `hetu-verdict/1`,
  `hetu-rotation-ceremony/1`, `hetu-revocation/1`) are unchanged. Subnet and
  settlement code is archive-only and was not folded.
- **CLI, replay image and SBOM renamed to Dirgha Witness.** The repository
  script is `hetu-subnet/dirgha-witness` (was `hetu-subnet/hetu`), with
  `dirgha-witness anchor` and `dirgha-witness monitor` verbs. The default
  monitor state file is `dirgha-witness-monitor-state.json`. The replay image
  is `dirgha-witness-replay:verify` with `DIRGHA_WITNESS_REPLAY_IMAGE` (the old
  `HETU_REPLAY_IMAGE` is still read as a fallback), the container working
  directory is `/dirgha-witness`, the SBOM tool and application names are
  `dirgha-witness-sbom` and `dirgha-witness`, the anchor client User-Agent is
  `dirgha-witness-anchor-client/1`, and the workflows are
  `dirgha-witness-ci.yml` and `dirgha-witness-container.yml`. Wire-format
  schema identifiers (`hetu-verdict/1`, `hetu-receipt/1`, `hetu-log-submit/1`,
  `hetu-monitor-state/1`) and the conformance format name `hetu` are unchanged.
  The PyPI package `hetu` is unrelated to this project. Also fixes a flaky
  Ed25519 tamper test that zeroed the last signature byte instead of flipping a
  bit.

### Added

- **End-to-end spine proof (`spine/`).** One reproducible sandbox demo wires
  Scan (Arniko) → Guard (Lokahi) → Witness SCITT (Hetu) → Pay spend cap
  (Abundance) → offline verify. `spine/run_spine.py` runs the four real
  components and writes a run directory; `spine/verify_spine.py` recomputes
  every digest and signature offline from public keys only (19 checks);
  `spine/chaos.py` runs 33 scenarios (SIGKILL before/after the state update at
  each stage boundary, pay-adapter crash with journal replay, 20 tamper
  mutations including rogue attestation and witness policies, receipt replay,
  offline copy); `spine/tests/test_verify.py` runs
  17 golden-bundle tests (including a guard that the scan fixtures are
  tracked). See `spine/README.md`.
- **in-toto v1.0 layouts (`attestation/layout.py`).** Signed layout and
  link metadata over OLPC canonical JSON (keyids = sha256 of the canonical key
  object), steps with thresholds, expected materials/products/command,
  inspections (opt-in with `run_inspections=True` and an `artifact_dir`),
  artifact rules `CREATE`/`DELETE`/`MODIFY`/`ALLOW`/`DISALLOW`/`REQUIRE`/
  `MATCH ... [IN src] WITH (MATERIALS|PRODUCTS) [IN dst] FROM step`, threshold
  equality, sublayouts, and links as legacy metadata or Link v0.3 DSSE
  envelopes. Cross-checked bidirectionally against the reference
  implementation (in-toto 3.1.0): layouts and links produced here verify with
  `in_toto.verifylib.in_toto_verify` and the reference's verify here.
- **More in-toto predicate validators.** Link v0.3, Test Result v0.1, Runtime
  Trace v0.2, SCAI v0.3, Release v0.1, Vulnerabilities v0.1/v0.2, SPDX 2.3/3
  and CycloneDX 1.x (with subject hash association), all dispatched from
  `validate_predicate` and summarised by `summarize_statement`.
- **TUF v1.0 verification (`attestation/tuf.py`).** Offline root, targets,
  snapshot and timestamp verification: role thresholds, expiry, root rotation
  (old and new root roles, one version at a time), timestamp -> snapshot ->
  targets consistency with optional raw-byte length/hash checks, target file
  hashes and rollback floors. Ed25519, ECDSA (PEM or raw point) and RSA keys.
  Tested against the real Sigstore root metadata v1, v15 and v16, including
  the v15 -> v16 rotation.
- **X.509 signing and certificate constraints (ITE-7, `attestation/x509.py`).**
  Layout `trustBundles` (roots and intermediates), step `cert_constraints`
  (common name, DNS names, emails, organizations, URIs, trust bundle ids;
  `"*"` wildcard, `[]` requires absence), certificate signatures on metadata
  and chain verification leaf -> intermediates -> root inside a bundle.
  Key and certificate signers count together toward a step's threshold.
- **Offline Sigstore and PEP 740 verification (`attestation/sigstore.py`).**
  DSSE signature with the leaf certificate, Fulcio chain to the Sigstore
  trusted root at the Rekor integrated time, Rekor signed entry timestamp,
  RFC 6962 inclusion proof and signed checkpoint (with the 4-byte log-id key
  hint), optional SAN identity and Fulcio issuer constraints, and Statement +
  predicate validation. Tested against the real PyPI PEP 740 provenance for
  pip 25.0 and the real Sigstore trusted root.
- **Rego policies through OPA (`attestation/rego.py`).** A
  `dirgha-attestation-policy/1` policy may carry a `rego` block (`policy`,
  optional `query`, default `data.dirgha.allow`); verification evaluates it
  with `opa eval` (`PATH` or `DIRGHA_WITNESS_OPA`) with the verification
  context as `input`, and fails closed with `rego_unavailable` when `opa`
  is absent. The result carries a `rego` summary covered by `result_digest`.
- **Producer CLI verbs.** `dirgha-witness layout sign|verify`,
  `dirgha-witness run` (record a Link v0.3 attestation, optional
  `--execute`), `dirgha-witness record start|stop` (two-phase recording),
  `dirgha-witness sign` (add or verify metadata signatures) and
  `dirgha-witness trust tuf|sigstore` (offline trust-root verification).
- **Release workflow.** `.github/workflows/release.yml` builds the sdist and
  wheel on a `v*` tag, checks the wheel installs and runs `conformance`, and
  publishes through PyPI trusted publishing (`pypi` environment).
- **in-toto attestation layer (`attestation/`).** Statement v1
  (`https://in-toto.io/Statement/v1`), DSSE v1.0.2 envelopes (PAE, Ed25519
  signatures, multi-signature, keyid = sha256(pubkey) as a hint only),
  `.intoto.jsonl` bundles, and validators for SLSA build provenance v1, SLSA
  Verification Summary Attestation, Simple Verification Result v0.2, and the
  Dirgha receipt (`https://dirgha.ai/attestation/receipt/v1`) and verdict
  (`https://dirgha.ai/attestation/verdict/v1`) predicates. Emitters wrap a
  `hetu-receipt/1` envelope, a `hetu-verdict/1` document or a verification
  result (SVR) in a signed Statement. `attestation.policy` verifies a bundle
  against a `dirgha-attestation-policy/1` policy (expiry, trusted keys with
  validity windows and revocation, per-requirement predicateType, signers,
  threshold, subject digests, builder/build-type/verifier/VSA/SVR/max-age
  constraints, optional DSSE-signed policy envelope) and returns a
  deterministic result with a BLAKE3 `result_digest`.
- **Unified `dirgha-witness` CLI.** New verbs `attest receipt|verdict|svr|statement`,
  `verify`, `inspect`, `conformance` and `version` alongside `anchor`, with
  `--json` output and exit codes 0 accepted, 1 refused, 2 usage/unreadable.
  `cli/__init__.py` carries `__version__ = "0.1.0"`.
- **Packaging.** `pyproject.toml` builds the `dirgha-witness` distribution
  (version 0.1.0, Apache-2.0, Python >= 3.11) with the `dirgha-witness`
  console script, the JSON schemas and both conformance vector sets as package
  data. `schemas/__init__.py` makes the schema directory a package. The PyPI
  name `dirgha-witness` is not yet published.
- **Attestation conformance suite.** `conformance/run_attestations.py` and
  `conformance/attestation_vectors/` (47 vectors: 21 accept, 26 refuse) cover
  DSSE signatures, PAE binding, multi-signature envelopes, Statement and
  DigestSet validation, SLSA provenance, VSA, SVR, the extra predicate types,
  bundles, policy evaluation, layouts, TUF roots and Sigstore/PEP 740
  provenance. The IR v0 suite keeps its 16 vectors.
- **Docs and policy.** `docs/attestations.md`, `docs/cli.md`,
  `docs/known-limits.md`, `SECURITY.md`; README quickstart fixed
  (`cd hetu-subnet`, lock-check arguments) and the attestation section added.
- **Tests.** `tests/test_attestation.py`, `tests/test_attestation_policy.py`,
  `tests/test_attestation_conformance.py`, `tests/test_cli.py`,
  `tests/test_packaging.py`, `tests/test_attestation_predicates.py`,
  `tests/test_layout.py`, `tests/test_tuf.py`, `tests/test_x509.py`,
  `tests/test_sigstore.py`, `tests/test_rego.py` and
  `tests/test_cli_producer.py`.
- **HET-04 external anchor client with an injectable transport.**
  `ledger.net` defines `HttpRequest`/`HttpResponse`, a stdlib
  `UrllibTransport` and typed fail-closed errors. `ledger.rfc3161` builds an
  RFC 3161 query, POSTs `application/timestamp-query`, and verifies the reply
  with a strict DER reader, CMS `SignedData` walk, TSTInfo/nonce/digest
  binding, certificate validity/EKU and RSA PKCS#1 v1.5 signature check;
  `ledger.log_client` submits an anchor hash to a generic append-only log and
  verifies the echoed hash, tree coordinates and optional Ed25519 checkpoint.
  Both clients take an injected `Transport` callable, attempt a submit exactly
  once, and never return a fake proof. `hetu anchor timestamp|log` adds
  `--dry-run` (prints the exact request and sends nothing), `--json`, TSA
  certificate pins and log-key pins. `tests/test_anchor_client.py`: 38 offline
  tests including a recorded OpenSSL TSA reply that round-trips.
- **HET-03 tile store wired into proofs, verification and the report.**
  `ledger.tile_wiring` resolves a tile root from `--tiles` or
  `HETU_TILE_ROOT` (no default path; unset keeps the full-leaf behaviour),
  and `TileLog` owns one store per tree with a self-checksummed
  `manifest.json` recording tree size, populated prefix and folded root.
  `python -m ledger.merkle root|inclusion|consistency|verify` accept
  `--tiles`, populate on first use, and serve every root and proof from
  `TiledMerkleTree`; `--no-tiles` overrides the environment and
  `--tiles-durable` opts into per-tile fsync (atomic rename is the default).
  A new `populate` verb creates or resumes a store and reads it back, so a
  corrupt tile fails the run. `ledger.transparency --tiles` uses one store
  per epoch at `<root>/<epoch>` and adds a per-epoch `tiles` block; reports
  without a tile root are byte-identical to before. Missing or corrupt tiles
  exit non-zero and are never silently repaired; leaves stand in only for
  ranges past the populated prefix and those ranges are reported in
  `leaf_fallback_ranges`. `ledger.tile_proofs` gains `coverage`,
  `fallback_ranges` and a resumable `populate` that refuses to overwrite or
  rewrite tiles inside the populated prefix.
- `hetu-subnet/tests/test_tile_wiring.py`: 17 offline tests for tile/leaf
  proof equivalence over random sizes, tile-derived verification, missing
  and corrupt tile exit codes, unchanged output with no tile root,
  idempotent and resumable populate, reported leaf fallback for an
  interrupted prefix, a subprocess restart that verifies with the leaves
  deleted, and tile-backed transparency reports.


- **HET-03 epoch tile and compact-range storage.** `ledger.tiles` persists
  aligned subtree hashes as `<root>/<level>/<index>` records with a
  self-describing header and sha256 checksum; `ledger.tile_proofs` serves
  roots, inclusion proofs and consistency proofs from those tiles, falling
  back to leaves when supplied. Tile-derived proofs are byte-identical to
  full-leaf proofs (property test over seeded random trees); a missing tile
  without a leaf source and a corrupt tile both fail closed. The existing
  `ledger.merkle` leaf API is unchanged; the hashing primitives it already
  used are now also exported as `leaf_hash`, `node_hash`, `split_index` and
  `merkle_hash`.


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

## 2026-12-19

- **Hetu bonded challenge window + deterministic bisection (H7).** Added
  `hetu-subnet/ledger/challenge.py`: bond-gated challenges accepted only
  inside the verdict's deterministic window `[issued_at, issued_at +
  window_secs]` with an injected clock (`now`), early/expired challenge
  refusal, and digest-checked challenge records. Deterministic bisection over
  canonically sorted rule ids resolves a disputed multi-rule verdict to one
  rule in at most `ceil(log2(n))` probes, with lowest-rule-id tie-breaking and
  input-order independence. Resolution compares the authoritative re-evaluation
  at that rule, returns the bond on `OVERTURNED` / slashes it on `UPHELD`,
  emits a replacement verdict carrying `supersedes` = the old verdict digest,
  and builds signed epoch heads with a `supersessions` commitment that the
  head digest and 76-byte anchor cover. Added offline
  `verify_supersession_chain` / `verify_bundle` and a `ledger/challenge.py`
  CLI (`bisect`, `open`, `resolve`, `anchor`, `verify`).
- Added `hetu-subnet/tests/test_challenge.py` (19 tests): window boundary and
  bond validation, tampered/expired challenge refusal, bond return/slash,
  bisection bound and tie-break/order-independence, deterministic repeats,
  superseded verdict anchoring with tamper detection, and CLI round trip.
- Added `docs/challenge.md`; updated `docs/architecture.md`, `README.md` and
  `hetu-subnet/ledger/__init__.py` exports.

- **Hetu settlement state machine (H6).** Added `hetu-subnet/ledger/settlement.py`:
  deterministic `created → funded → delivered → settled / disputed → resolved`
  and `expired → refunded` / `cancelled` state graph with explicit transition
  table, role and actor-identity authorization, dispute-window and expiry
  guards, idempotency keys with replay/conflict handling, terminal-state
  immutability, hash-chained audit receipts, atomic JSON persistence, offline
  `verify_job`, and a `ledger/settlement.py` CLI (`create`, `apply`, `show`,
  `verify`). Expiry `expire`/`refund` are permissionless and cannot be blocked
  by a counterparty; any escrowed state can be refunded by any actor at or
  after `expires_at`.
- Added `hetu-subnet/tests/test_settlement.py` (28 tests): full transition and
  authorization matrices, guard/payload/command validation, idempotent replay,
  double-settle rejection, expiry-refund-unblockable property across
  states/actors/times plus seeded random sequences, audit-chain tamper
  detection, persistence, and CLI coverage.
- Added `docs/settlement.md`; updated `docs/architecture.md`, `README.md` and
  `hetu-subnet/ledger/__init__.py` exports.
## 2026-12-19 — External anchoring (H5 slice)

- Added `hetu-subnet/ledger/external.py`: pluggable external anchor adapter
  interface (`submit(anchor_hash) -> pending ticket`, `check(ticket) ->
  complete proof`) with `timestamp-v1` and `transparency-log-v1` adapters over
  an injectable transport, plus `ReplayTransport` for recorded offline
  fixtures (no network).
- Added independent offline proof verification (`verify_external_proof`,
  `verify_timestamp_proof`, `verify_transparency_log_proof`) binding the proof
  to our 32-byte anchor hash; absence, mismatch and tampering fail closed.
- Added persisted `AnchorLifecycleStore` with `pending`/`submitted`/
  `complete`/`failed` states, transition timestamps, bounded retries and
  idempotent duplicate submission, plus the `ledger/external.py` CLI
  (`submit`, `poll`, `verify`, `list`).
- Added offline fixtures and `tests/test_external_anchor.py` (22 tests) and
  docs in `docs/external-anchoring.md`.

All notable changes to Hetu are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- **H4 receipt ingestion** (`hetu-subnet/ledger/receipts.py`): canonical
  `hetu-receipt/1` envelope parsing, BLAKE3-256 + Ed25519 signature
  verification, and a revocable/expiring `hetu-key-trust/1` trust store.
  Rejections carry named reasons (`malformed`, `bad_signature`, `unknown_key`,
  `key_revoked`, `key_expired`, `key_not_yet_valid`, `replay`, `conflict`).
  `ReceiptStore` persists a deterministic `hetu-receipt-store/1` application
  log: identical duplicate receipts return the prior result without
  double-applying, while same-id/different-content receipts are refused as
  conflicts. Added `ingest`/`verify` CLI entrypoints with exit codes 0/1/2,
  deterministic fixture vectors at
  `hetu-subnet/tests/fixtures/receipts/vectors-v1.json`, tests in
  `hetu-subnet/tests/test_receipts.py`, and
  [`docs/receipt-ingestion.md`](docs/receipt-ingestion.md).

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

## 2026-12-19 — H1 verdict determinism spec + cross-implementation vectors

- Added `docs/VERDICT-DETERMINISM.md`: normative `hetu-verdict/1` contract for
  strict input normalization, RFC 8785 (JCS) canonical JSON, UTF-16 rule
  evaluation order, three-valued matcher truth table, forbid/unknown/deny
  tie-breaking, output schema, BLAKE2b-256 digests and error codes.
- Added Python reference (`hetu-subnet/verdict/reference.py`) and an
  independent Node.js implementation (`hetu-subnet/verdict/independent.mjs`)
  with its own strict JSON parser, JCS serializer and BigInt BLAKE2b-256; no
  new runtime dependencies.
- Added shared vectors (`hetu-subnet/verdict/vectors/verdict-vectors.json`,
  26 cases), a seeded SplitMix64 case generator (`hetu-subnet/verdict/generate.py`),
  a comparison harness with named JSON-path diffs (`hetu-subnet/verdict/check.py`)
  and CLI (`hetu-subnet/verdict/cli.py`).
- Added `hetu-subnet/tests/test_verdict_determinism.py`: shared vectors pinned
  to both implementations, generator determinism, parity with `policy.engine`
  decision fields, BLAKE2b block-boundary vectors, named-diff failure test and
  the H1 gate asserting 1,000 randomized cases (seed `20261219`) are
  byte-identical across both implementations.
- CI (`hetu-ci.yml`) installs Node 22 and runs the explicit 1,000-case
  determinism gate.
## Unreleased

### Added
- H2 epoch Merkle proof surface: `ledger.merkle` now caches subtree hashes
  for O(n) build and O(log n) proof generation, adds the `inclusion_proof`
  module-level wrapper and exports `EMPTY_ROOT_HEX`, and ships an offline
  `python3 -m ledger.merkle` CLI (`root`, `inclusion`, `consistency`,
  `verify`) with pinned-root checks and JSON proof bundles.
- RFC 6962 known-answer tests (`tests/test_merkle_rfc6962.py`): leaf hashes,
  roots for sizes 1..8, inclusion paths, canonical consistency proofs
  (including power-of-two omission cases), tampered/malformed proof and
  wrong-tree-size rejection, CLI round-trip tests, and a 10,000-leaf
  proof build/verify timing test.
- `docs/merkle-proofs.md` documenting hashing, proof formats, API, CLI,
  vectors and the recorded 10k-leaf timing.

### Fixed
- Consistency proofs now emit the canonical RFC 6962 `SUBPROOF` form
  (omitting the already-known first root for power-of-two first sizes) and
  `verify_consistency` follows the RFC 6962 bitwise algorithm instead of
  the previous self-consistent variant. Malformed root hex is rejected with
  `ProofError` in both inclusion and consistency verification.

## 2026-12-20 — HET-08 follow-up: `hetu monitor` verb, 0/1/2 exit contract, persisted state

### Added
- `hetu-subnet/monitor/cli.py`: the `hetu monitor` verb
  (`python3 -m monitor.cli monitor --log DIR --once|--interval`), wiring
  the auditor, the pairwise split detector and persisted state into one
  check with JSON output (`--json`) and the published exit contract:
  0 clean, 1 integrity finding (split/equivocation/degraded), 2 error.
  A single watched log no longer reports `INSUFFICIENT_MIRRORS`; that
  finding is reserved for actual cross-mirror runs.
- `hetu-subnet/monitor/state.py`: small, atomic, fail-closed local audit
  state (`hetu-monitor-state/1`) remembering each mirror's last tip and
  the first root per tree size, so `ROLLBACK`, `SPLIT_SAME_SIZE` and
  `EPOCH_ROLLBACK` are detected across runs; corrupt, wrong-schema or
  wrong-log state is rejected with exit 2.
- `hetu-subnet/tests/test_monitor_cli.py`: 16 offline tests — clean
  sequence and state advance, same-size split across runs, rollback,
  consistency-proof failure, corrupt/wrong-schema/wrong-log state,
  cross-mirror split, interval loop, JSON shape and CLI exit codes 0/1/2.
- `docs/monitor.md`: `hetu monitor` CLI, exit contract, state checks.
