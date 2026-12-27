# Known limits

Stated plainly so a reviewer does not have to discover them. Each item names
what is missing and what exists instead.

## Attestation layer

- **Keyless signing is verify-only.** Sigstore bundles and PEP 740 provenance
  documents are verified offline: DSSE signature, Fulcio chain to the trusted
  root, Rekor SET, RFC 6962 inclusion proof, signed checkpoint and identity
  constraints. There is no OIDC/Fulcio signing flow (no network, no token
  exchange), no CT log (SCT) verification, no timestamp-authority verification
  and no `messageSignature` bundle support (DSSE bundles only).
- **TUF is offline only.** Root, targets, snapshot and timestamp metadata are
  verified, including rotation and rollback protection, but there is no network
  TUF client (no update workflow, no delegated-targets roles). Trusted keys can
  still be carried in the policy file or pinned on the command line.
- **X.509 (ITE-7) covers legacy metadata signatures.** Certificate-signed link
  metadata with `trustBundles` and `cert_constraints` is supported; DSSE
  envelopes carry certificates only through the Sigstore bundle path.
- **Rego needs the `opa` binary.** Policies with a `rego` block are evaluated
  by shelling out to `opa eval` (`PATH` or `DIRGHA_WITNESS_OPA`); there is
  no embedded interpreter, and verification fails closed with
  `rego_unavailable` when `opa` is absent.
- **Layout inspections are opt-in.** A layout that declares inspections is
  refused unless the caller passes `run_inspections=True` and an
  `artifact_dir`; inspection commands run in a temporary directory holding
  only the product files, not in the caller's working directory.
- **No VSA emission by default.** `vsa_statement` exists as a builder, but
  `dirgha-witness attest` emits SVR (`https://in-toto.io/attestation/svr/v0.2`)
  for verification results because Dirgha Witness is not a SLSA-level
  verifier and does not invent a level.
- **Subject matching is by digest only.** Policy subjects are matched on
  digest entries; `name` is informational, per the in-toto Statement spec.
- **No transparency-log retrieval.** Bundles and provenance documents are
  verified from the data supplied; there is no network fetch of missing
  attestations or log entries.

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
- **No GitHub release or tag yet.** Source install from the repository. A
  tag-triggered release workflow (`.github/workflows/release.yml`) builds the
  sdist and wheel and publishes through PyPI trusted publishing once the
  repository is configured as a trusted publisher for the `pypi` environment.
- **Python 3.11+.** The hash-pinned lock (`requirements.txt`) is resolved for
  CPython 3.11 on Linux x86_64; other interpreters resolve the same versions
  without the lock's hashes.

## Verification and assurance

- **No external security audit of the attestation layer.** The repository's
  primitives are tested offline; an independent audit has not been performed.
- **No fuzzing campaign.** Malformed inputs are covered by unit tests and the
  47-vector conformance suite, not by a continuous fuzzer.
- **Single implementation.** There is no independent second-language
  implementation of the attestation layer (the verdict arithmetic has a
  Python/Node cross-check; the attestation layer does not).
- **No network deployment.** The transport tier is loopback; settlement on a
  public network is planned.
