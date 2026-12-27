# Attestations — in-toto interop, predicates and policy verification

Dirgha Witness speaks the in-toto Attestation Framework v1.2 so a Dirgha
receipt, verdict or verification result can be consumed by the tools an
enterprise already runs (GitHub artifact attestations, PyPI/npm provenance
verifiers, GUAC, Tekton Chains, admission controllers) and so Dirgha Witness
can verify attestations produced elsewhere.

The layer is pure data plus Ed25519, ECDSA and RSA verification over DSSE PAE
bytes and OLPC canonical JSON. It never contacts the network and never invents
a SLSA level.

## Layers

| Layer | Spec | Module |
|---|---|---|
| Envelope | DSSE v1.0.2 (`dsse-lf/dsse`) | `attestation.dsse` |
| Statement | in-toto Statement v1 (`https://in-toto.io/Statement/v1`) | `attestation.statement` |
| Predicates | SLSA provenance v1, VSA v1, SVR v0.2, Link v0.3, Test Result v0.1, Runtime Trace v0.2, SCAI v0.3, Release v0.1, Vulnerabilities v0.1/v0.2, SPDX 2.3/3, CycloneDX 1.x, Dirgha receipt/verdict | `attestation.predicates` |
| Bundle | JSON Lines `.intoto.jsonl` | `attestation.bundle` |
| Policy | `dirgha-attestation-policy/1` (optional Rego via OPA) | `attestation.policy`, `attestation.rego` |
| Layout | in-toto v1.0 layouts, artifact rules, thresholds, sublayouts, inspections | `attestation.layout` |
| TUF | TUF v1.0 root/targets/snapshot/timestamp, rotation, rollback protection | `attestation.tuf` |
| X.509 | ITE-7 trust bundles, certificate constraints, certificate signatures | `attestation.x509` |
| Sigstore | Fulcio chain, Rekor SET/inclusion proof/checkpoint, PEP 740 provenance | `attestation.sigstore` |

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
| `https://in-toto.io/attestation/link/v0.3` | `name`, `command`, `materials` (ResourceDescriptors with name and digest), optional `byproducts`, `environment` | Products are the Statement subjects; subject names must be unique. Accepted as link metadata by the layout verifier. |
| `https://in-toto.io/attestation/test-result/v0.1` | `result` (`PASSED`/`WARNED`/`FAILED`), `configuration` (ResourceDescriptors), optional `url`, `passedTests`, `warnedTests`, `failedTests` | |
| `https://in-toto.io/attestation/runtime-trace/v0.2` | `monitor.type`, `monitoredProcess.{hostID,type,event}`, `monitorLog` | Optional `monitor.configSource`, `monitor.tracePolicy`, `monitorLog.fileAccess` descriptors, `metadata`. |
| `https://in-toto.io/attestation/scai/v0.3` | non-empty `attributes[]` with `attribute`, optional `target`, `evidence`, `conditions` | Optional `producer` descriptor. |
| `https://in-toto.io/attestation/release/v0.1` | `purl` with type, name and version (`pkg:type/name@version`), optional `packageId` | |
| `https://in-toto.io/attestation/vulns/v0.2` (and v0.1) | `scanner.uri`, `scanner.db.lastUpdate`, `scanner.result[]` with `id` or `vulnerability.id` | |
| `https://spdx.dev/Document/v2.3` (and legacy `https://spdx.dev/Document`) | `spdxVersion` `SPDX-2.x`, `SPDXID`, `dataLicense`, `documentNamespace`, `name`, `creationInfo.{created,creators}` | Optional `packages`. |
| `https://spdx.dev/Document/v3` | `@context`, non-empty `@graph` | |
| `https://cyclonedx.org/bom/v1` | `bomFormat: CycloneDX`, `specVersion` `1.x`, positive `version` | When the Statement subjects are supplied, at least one `metadata.component.hashes` entry must match a subject digest by algorithm and value. |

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

# Record a step as a Link v0.3 attestation and verify a signed layout
dirgha-witness run --step build --key <64-hex> --material src/main.c --product app.tar.gz --command make dist --out build.env.json
dirgha-witness layout sign layout.body.json --key <64-hex> --out layout.json
dirgha-witness layout verify layout.json --link build.env.json --link package.link.json --owner-key <64-hex> --now 1798761600 --json

# Verify a TUF root chain and a Sigstore/PEP 740 provenance bundle offline
dirgha-witness trust tuf --root root.json --trusted-root old-root.json --now 1798761600 --json
dirgha-witness trust sigstore provenance.json --trusted-root trusted_root.json --identity <SAN> --issuer <issuer> --json

# Run both conformance suites (IR v0 16 vectors + attestation 47 vectors)
dirgha-witness conformance --json
```

See [`docs/cli.md`](cli.md) for every flag and exit code.

## Layouts (in-toto v1.0)

`attestation.layout` implements the layout layer of the in-toto specification
v1.0 and interoperates with the reference implementation (a layout and links
produced here verify with `in_toto.verifylib.in_toto_verify` 3.1.0, and the
reference's layouts and links verify here):

- signed layout metadata (`{"signatures": [...], "signed": {...}}`) with
  Ed25519 signatures over the OLPC canonical JSON of `signed`; keyids are
  `sha256(canonical key object)`;
- steps with `threshold`, `pubkeys`, `expected_materials`,
  `expected_products` and `expected_command`;
- inspections with `run`, `expected_materials` and `expected_products`
  (opt-in: `run_inspections=True` plus an `artifact_dir`; a layout that
  declares inspections fails closed without it);
- artifact rules `CREATE`, `DELETE`, `MODIFY`, `ALLOW`, `DISALLOW`,
  `REQUIRE` and `MATCH <pattern> [IN <src>] WITH (MATERIALS|PRODUCTS)
  [IN <dst>] FROM <step>` with the reference firewall semantics;
- threshold equality (all links for a step must report identical materials and
  products) and sublayouts (a functionary supplies a signed layout; the
  summary link carries the first step's materials and the last step's
  products);
- links as legacy `_type: "link"` metadata or as Link v0.3 attestations in
  DSSE envelopes (the reference verifier only accepts legacy links).

```python
from attestation import sign_metadata, verify_layout

result = verify_layout(layout_metadata, links, owner_keys=[owner_pubkey], now=1798761600)
result.ok, result.steps, result.errors, result.layout_digest
```

## TUF trust roots

`attestation.tuf` verifies TUF v1.0 metadata offline:

- `verify_root`: self-signature threshold, expiry, and rotation from a trusted
  root (same version must be identical; a newer root must be exactly one
  version ahead and signed by both the old and the new root role);
- `verify_targets`, `verify_snapshot`, `verify_timestamp`: role thresholds,
  expiry, and the timestamp -> snapshot -> targets version/length/hash chain;
- `verify_tuf_chain`: the whole chain with optional raw file bytes for
  length/hash checks and `trusted_versions` rollback floors;
- `verify_target_file`: target length and hashes.

Ed25519, ECDSA (P-256/P-384/P-521, PEM or raw point) and RSA keys are
supported. The test fixtures are the real Sigstore root metadata: v1, v15 and
v16 self-verify, and v15 -> v16 rotation verifies offline.

## X.509 signers (ITE-7)

`attestation.x509` implements the draft ITE-7:

- a layout may carry `trustBundles` (`{bundleid: {bundleid, roots,
  intermediates}}`, PEM certificates);
- a step may carry `cert_constraints` (`common_name`, `dns_names`,
  `emails`, `organizations`, `trustBundleIds`, `uris`; `"*"` matches any
  value, `[]` requires the attribute to be absent);
- a metadata signature may carry `certificate` (the PEM leaf certificate);
- `verify_layout` accepts a link when its certificate chains leaf ->
  intermediates -> root inside a trust bundle, is valid at `now`, and
  satisfies at least one of the step's constraints. Key and certificate
  signers count together toward the threshold, and distinct certificates count
  as distinct signers.

## Sigstore and PEP 740 provenance

`attestation.sigstore` verifies Sigstore bundles and PEP 740 provenance
documents offline, with no cosign binary and no network:

- the DSSE signature over `PAE(payloadType, payload)` with the leaf
  certificate key;
- the Fulcio certificate chain to a certificate authority in the Sigstore
  trusted root, valid at the Rekor integrated time;
- every Rekor entry: signed entry timestamp (SET), RFC 6962 inclusion proof
  and signed checkpoint (with the 4-byte log-id key hint), bound to the
  bundle's payload hash and signature;
- optional identity constraints: SAN email/URI (`identity`) and the Fulcio
  issuer extension (`issuer`);
- the Statement and predicate are validated with the same validators as the
  rest of the layer.

```python
from attestation import parse_trusted_root, verify_sigstore_document

root = parse_trusted_root(trusted_root_json)
results = verify_sigstore_document(provenance_json, root, identity=..., issuer=...)
```

The tests run against the real PyPI PEP 740 provenance for pip 25.0 and the
real Sigstore trusted root.

## Rego policies

A `dirgha-attestation-policy/1` policy may carry an optional `rego` block:

```json
"rego": {
  "policy": "package dirgha\ndefault allow := false\nallow if { every r in input.requirements { r.ok } }",
  "query": "data.dirgha.allow"
}
```

`attestation.rego` evaluates the module with `opa eval` (the `opa` binary on
`PATH` or `DIRGHA_WITNESS_OPA`), passing the verification context as
`input` (`policy`, `now`, `requirements`, `envelopes`,
`matched_subjects`, `statements`). The query must evaluate to a boolean, an
object with `allow` or `deny`, or a set (empty allows). When `opa` is not
installed the verification fails closed with `rego_unavailable`. The result
carries a `rego` summary and the `result_digest` covers it.

## Conformance vectors

`hetu-subnet/conformance/attestation_vectors/` holds 47 static vectors:
21 accept and 26 refuse, covering DSSE signatures, PAE binding, multi-signature
envelopes, Statement and DigestSet validation, the predicate types above,
bundles, policy evaluation, layouts, TUF roots and Sigstore/PEP 740
provenance. Run them with:

```bash
cd hetu-subnet
python3 conformance/run_attestations.py --vectors conformance/attestation_vectors
```

Exit codes: 0 every vector matched, 1 at least one mismatch, 2 usage error.
The IR v0 suite (`conformance/run.py`, 16 vectors) is unchanged.

## Known limits

See [`docs/known-limits.md`](known-limits.md). In short: Sigstore bundles and
PEP 740 provenance are verified offline but keyless signing (an OIDC/Fulcio
flow) is not implemented; Rego policies need the `opa` binary; TUF metadata is
verified offline but there is no network TUF client; only DSSE Sigstore bundles
are supported (no `messageSignature` bundles, no CT log or timestamp-authority
verification).
