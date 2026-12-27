# Known limits

Stated plainly so a reviewer does not have to discover them. Each item names
what is missing and what exists instead.

## Attestation layer

- **No keyless signing (Sigstore/Fulcio) and no Rekor inclusion proofs.**
  Envelopes are signed with operator-held Ed25519 keys and verified offline
  against a policy key table. Sigstore bundles, Fulcio certificate chains,
  Rekor checkpoints and inclusion proofs are not verified yet. The
  `dirgha-witness anchor` client submits to an RFC 3161 TSA or a generic
  transparency log and verifies the reply locally, but it does not retrieve a
  Rekor inclusion proof for an attestation.
- **No TUF root distribution.** Trusted keys are carried in the policy file
  (with `not_before`, `expires_at`, `revoked` fields) or pinned on the command
  line. There is no TUF `root.json` / key-rotation metadata verification.
- **No X.509 signing or certificate-constrained signers (ITE-7).** Only raw
  Ed25519 public keys are trusted; `keyid` must equal `sha256(pubkey)`.
- **No Rego policy engine.** Policy constraints are a fixed declarative JSON
  set (`builder_id`, `build_type`, `verifier_id`, `verification_result`,
  `verified_levels_include`, `properties_include`, `max_age_s`). Arbitrary
  policy logic is not evaluated.
- **No legacy in-toto v1.0 layout verifier.** Layouts (steps, inspections,
  artifact rules `CREATE`/`DELETE`/`MODIFY`/`ALLOW`/`DISALLOW`/`REQUIRE`/`MATCH`,
  thresholds, sublayouts) and link metadata are not verified. The modern
  attestation layer (Statement + DSSE + bundle + policy) is implemented
  instead.
- **No VSA emission by default.** `vsa_statement` exists as a builder, but
  `dirgha-witness attest` emits SVR (`https://in-toto.io/attestation/svr/v0.2`)
  for verification results because Dirgha Witness is not a SLSA-level
  verifier and does not invent a level.
- **Subject matching is by digest only.** Policy subjects are matched on
  digest entries; `name` is informational, per the in-toto Statement spec.
- **No transparency-log inclusion retrieval for bundles.** A bundle is
  verified from the envelopes it contains; there is no network fetch of
  missing attestations.

## Packaging and distribution

- **Not published to PyPI yet.** `pyproject.toml` builds the `dirgha-witness`
  distribution and the `dirgha-witness` console script; the PyPI name
  `dirgha-witness` is unclaimed as of 27 December 2026. The unrelated PyPI
  package `hetu` 0.0.2 is not this project.
- **Top-level module names.** The wheel installs the existing package names
  (`verifier`, `ledger`, `ir`, `policy`, `attestation`, `cli`, `monitor`,
  `verdict`, `conformance`, `tools`, `schemas`) rather than a single
  `dirgha_witness` namespace. A namespace rename is a separate change.
- **`subnet/` and `runner/` are source-only.** The Bittensor transport tier
  (`requirements-subnet.txt`, `bittensor==11.3.7`) and the Docker replay
  runner are not part of the base wheel.
- **No GitHub release or tag yet.** Source install from the repository.
- **Python 3.11+.** The hash-pinned lock (`requirements.txt`) is resolved for
  CPython 3.11 on Linux x86_64; other interpreters resolve the same versions
  without the lock's hashes.

## Verification and assurance

- **No external security audit of the attestation layer.** The repository's
  primitives are tested offline; an independent audit has not been performed.
- **No fuzzing campaign.** Malformed inputs are covered by unit tests and the
  20-vector conformance suite, not by a continuous fuzzer.
- **Single implementation.** There is no independent second-language
  implementation of the attestation layer (the verdict arithmetic has a
  Python/Node cross-check; the attestation layer does not).
- **No network deployment.** The transport tier is loopback; settlement on a
  public network is planned.
