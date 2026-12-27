# Attestations — in-toto interop, predicates and policy verification

Dirgha Witness speaks the in-toto Attestation Framework v1.2 so a Dirgha
receipt, verdict or verification result can be consumed by the tools an
enterprise already runs (GitHub artifact attestations, PyPI/npm provenance
verifiers, GUAC, Tekton Chains, admission controllers) and so Dirgha Witness
can verify attestations produced elsewhere.

The layer is pure data plus Ed25519 verification over DSSE PAE bytes. It never
contacts the network and never invents a SLSA level.

## Layers

| Layer | Spec | Module |
|---|---|---|
| Envelope | DSSE v1.0.2 (`dsse-lf/dsse`) | `attestation.dsse` |
| Statement | in-toto Statement v1 (`https://in-toto.io/Statement/v1`) | `attestation.statement` |
| Predicates | SLSA provenance v1, VSA v1, SVR v0.2, Dirgha receipt/verdict | `attestation.predicates` |
| Bundle | JSON Lines `.intoto.jsonl` | `attestation.bundle` |
| Policy | `dirgha-attestation-policy/1` | `attestation.policy` |

### Statement

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {"name": "app.tar.gz", "digest": {"sha256": "<64 lowercase hex>"}}
  ],
  "predicateType": "https://slsa.dev/provenance/v1",
  "predicate": { }
}
```

- `subject` is non-empty and every subject MUST carry a `digest` (DigestSet:
  algorithm -> lowercase hex; `sha256`, `sha512`, `sha3_*`, `blake2b/s`,
  `blake3`, `gitCommit`, `gitTree`, `gitBlob`, `gitTag`, ... are length-checked).
- `predicateType` is an absolute TypeURI with a lowercase scheme and authority.
- Unrecognized fields are ignored (in-toto parsing rules: extension fields).
- Timestamps are RFC 3339 UTC strings ending in `Z`.

### Envelope (DSSE v1.0.2)

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 of the Statement JSON>",
  "signatures": [{"keyid": "<sha256 of the raw Ed25519 public key>", "sig": "<base64>"}]
}
```

- `SIGNATURE = Sign(PAE(UTF8(PAYLOAD_TYPE), SERIALIZED_BODY))` where
  `PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body`.
- `payloadType` is `application/vnd.in-toto+json` or
  `application/vnd.in-toto.<predicate>+json`.
- `keyid` is an unauthenticated hint (DSSE protocol). Verification tries the
  hinted key first and then every other trusted key; a signature counts only
  when Ed25519 over the PAE bytes verifies against a trusted key.
- Multiple signatures are allowed; an envelope is valid when at least one
  signature verifies against a trusted key.
- `keyid = sha256(raw 32-byte Ed25519 public key)` in lowercase hex
  (`attestation.keyid_for_pubkey`).

### Bundle

A bundle is JSON Lines (`.intoto.jsonl`, media type
`application/vnd.in-toto.bundle`). Each line is a DSSE envelope; the bundle is
not authenticated as a whole. Unrecognized lines are counted and ignored, and
line order never matters.

## Predicate types

| predicateType | Required fields | Notes |
|---|---|---|
| `https://slsa.dev/provenance/v1` | `buildDefinition.buildType`, `buildDefinition.externalParameters`, `runDetails.builder.id` | Optional `internalParameters`, `resolvedDependencies`, `builder.version`, `builderDependencies`, `metadata.{invocationId,startedOn,finishedOn}`, `byproducts` validated when present. |
| `https://slsa.dev/verification_summary/v1` | `verifier.id`, `timeVerified`, `verificationResult` (`PASSED`/`FAILED`), `verifiedLevels`, `slsaVersion` (`MAJOR.MINOR`) | Optional `resourceUri`, `policy.{uri,digest}`, `inputAttestations`, `dependencyLevels`. |
| `https://in-toto.io/attestation/svr/v0.2` | `verifier.id`, `verifier.policies` (array, may be empty), `timeCreated`, `properties` | Simple Verification Result; the right predicate for a verifier that is not asserting a SLSA level. |
| `https://dirgha.ai/attestation/receipt/v1` | predicate is a `hetu-receipt/1` envelope | Structure and the receipt's own Ed25519 signature are both verified. |
| `https://dirgha.ai/attestation/verdict/v1` | predicate is a `hetu-verdict/1` document | The canonical verdict digest is recomputed and checked. |

Any other predicateType is accepted as opaque data; policy can still require
it by type, signer and subject digest.

## Policy verification

A policy is JSON (schema `dirgha-attestation-policy/1`), optionally wrapped in
a DSSE envelope signed by a pinned policy key.

```json
{
  "schema": "dirgha-attestation-policy/1",
  "name": "release-policy",
  "expires": 1798761600,
  "keys": {
    "<keyid = sha256(pubkey)>": {
      "pubkey": "<64 lowercase hex Ed25519 public key>",
      "label": "ci-builder",
      "not_before": 0,
      "expires_at": null,
      "revoked": false
    }
  },
  "requirements": [
    {
      "id": "build",
      "predicate_type": "https://slsa.dev/provenance/v1",
      "signers": ["<keyid>"],
      "threshold": 1,
      "subjects": [{"name": "app.tar.gz", "digest": {"sha256": "<64 hex>"}}],
      "constraints": {
        "builder_id": "https://github.com/actions/runner/github-hosted",
        "build_type": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
        "max_age_s": 86400
      }
    }
  ]
}
```

Semantics:

1. `expires` is required (integer Unix seconds). A policy evaluated after
   `expires` fails with `policy_expired`.
2. Every keyid MUST equal `sha256(raw Ed25519 public key)`. Revoked keys,
   keys before `not_before` and keys after `expires_at` never count.
3. Each envelope is verified against the policy keys. An envelope that fails
   verification is ignored, never fatal (monotonic principle: ignoring an
   attestation cannot turn a DENY into an ALLOW).
4. A requirement is satisfied when at least `threshold` distinct trusted
   signers appear among valid envelopes whose `predicateType` matches, whose
   subject digests contain every required subject digest, and whose predicate
   satisfies every constraint.
5. Unknown policy fields, unknown constraint keys, duplicate requirement ids
   and thresholds above the declared signer count are refused.

Constraints:

| Constraint | Applies to | Meaning |
|---|---|---|
| `builder_id` | SLSA provenance | `runDetails.builder.id` must equal the value. |
| `build_type` | SLSA provenance | `buildDefinition.buildType` must equal the value. |
| `verifier_id` | VSA, SVR | `verifier.id` must equal the value. |
| `verification_result` | VSA | `verificationResult` must equal `PASSED` or `FAILED`. |
| `verified_levels_include` | VSA | `verifiedLevels` must include every listed level. |
| `properties_include` | SVR | `properties` must include every listed property. |
| `max_age_s` | any predicate with a timestamp | The predicate timestamp (VSA `timeVerified`, SVR `timeCreated`, provenance `finishedOn`/`startedOn`, receipt `issued_at`) must not be in the future and must be at most `max_age_s` seconds old at `now`. |

The verification result is deterministic JSON with a BLAKE3 `result_digest`
over its canonical form, so it can be anchored or wrapped in an SVR
attestation (`dirgha-witness attest svr`).

## CLI

```bash
# Wrap a Dirgha receipt as a signed in-toto attestation
dirgha-witness attest receipt --receipt receipt.json --key <64-hex> --out receipt.intoto.json

# Wrap a Dirgha verdict
dirgha-witness attest verdict --verdict verdict.json --key <64-hex> --out verdict.intoto.json

# Verify a bundle against a policy (exit 0 pass, 1 fail, 2 usage)
dirgha-witness verify --bundle bundle.intoto.jsonl --policy policy.json --now 1798761600 --json

# Emit a Simple Verification Result from the verification result
dirgha-witness attest svr --result result.json --key <64-hex> --out svr.intoto.json

# Inspect a Statement, envelope or bundle
dirgha-witness inspect bundle.intoto.jsonl --keys trusted.json --json

# Run both conformance suites (IR v0 16 vectors + attestation 20 vectors)
dirgha-witness conformance --json
```

See [`docs/cli.md`](cli.md) for every flag and exit code.

## Conformance vectors

`hetu-subnet/conformance/attestation_vectors/` holds 20 static vectors:
7 accept and 13 refuse, covering DSSE signatures, PAE binding, multi-signature
envelopes, Statement and DigestSet validation, SLSA provenance, VSA, SVR,
bundles and policy evaluation. Run them with:

```bash
cd hetu-subnet
python3 conformance/run_attestations.py --vectors conformance/attestation_vectors
```

Exit codes: 0 every vector matched, 1 at least one mismatch, 2 usage error.
The IR v0 suite (`conformance/run.py`, 16 vectors) is unchanged.

## Known limits

See [`docs/known-limits.md`](known-limits.md). In short: keyless Sigstore
signing and Rekor inclusion proofs, TUF root distribution, X.509 signing
(ITE-7), a Rego policy engine and the legacy in-toto v1.0 layout verifier are
not implemented yet.
