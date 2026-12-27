# Command-line reference — `dirgha-witness`

One console script, eleven verbs. Every verb exits with:

| Exit code | Meaning |
|---|---|
| 0 | verified / accepted / written |
| 1 | the input was refused (fail closed) |
| 2 | usage error, unreadable input, transport or operational failure |

Install from a clone (`pip install .`) or run `python3 hetu-subnet/dirgha-witness`
from the repository root.

## `dirgha-witness anchor`

Submit an epoch anchor hash to an RFC 3161 timestamp authority or an
append-only transparency log, and verify the proof locally.

```bash
dirgha-witness anchor timestamp --url https://tsa.example/ --head 7.head.json
dirgha-witness anchor timestamp --url https://tsa.example/ --digest <64 hex> --dry-run
dirgha-witness anchor log --url https://log.example/submit --head 7.head.json --json
```

Flags: `--url`, `--head` or `--digest`, `--dry-run`, `--json`, `--timeout`,
`--nonce`, `--tsa-cert-sha256` (repeatable), `--log-key LOG_ID=HEX` (repeatable),
`--idempotency-key`. See [`docs/external-anchor-client.md`](external-anchor-client.md).

## `dirgha-witness attest`

Wrap a Dirgha receipt, verdict or verification result in a signed in-toto
Statement inside a DSSE envelope (`application/vnd.in-toto+json`).

```bash
dirgha-witness attest receipt --receipt receipt.json --key <64-hex> [--keyid ID] [--out FILE] [--json]
dirgha-witness attest verdict --verdict verdict.json --key <64-hex> [--keyid ID] [--out FILE] [--json]
dirgha-witness attest svr --result result.json --key <64-hex> [--verifier-id URI] [--subject NAME=ALG:HEX ...] [--policy-descriptor FILE] [--time-created RFC3339] [--now UNIX] [--out FILE] [--json]
dirgha-witness attest statement --predicate-type URI --predicate FILE --subject NAME=ALG:HEX ... --key <64-hex> [--out FILE] [--json]
```

- Without `--out` the envelope JSON is printed to stdout.
- With `--out` the envelope is written to the file and a one-line summary (or
  a JSON summary with `--json`) is printed.
- `--keyid`, when given, must equal `sha256(pubkey)`.
- `attest svr` derives subjects from the verification result's
  `matched_subjects` unless `--subject` is given; the default verifier id is
  `https://dirgha.ai/witness/attestation-verifier/v1`.

## `dirgha-witness verify`

Verify a bundle (or single envelope) against an attestation policy.

```bash
dirgha-witness verify --bundle bundle.intoto.jsonl --policy policy.json [--now UNIX] [--policy-key HEX ...] [--out FILE] [--json]
```

- `--now` fixes the evaluation time in Unix seconds for reproducible runs
  (default: current time).
- `--policy-key` is required when the policy file is a DSSE-signed policy
  envelope; repeatable.
- `--out` writes the JSON verification result; `--json` prints it.
- Exit 0 when every requirement is satisfied, 1 when the policy fails or is
  expired, 2 for unreadable input or an invalid policy.
- The result includes `policy_digest`, per-requirement `reason`
  (`satisfied`, `no_matching_attestation`, `subject_mismatch`,
  `constraint_failed`, `insufficient_signers`), per-envelope validity and
  `result_digest`.

## `dirgha-witness inspect`

Summarize a Statement, a DSSE envelope, a JSON array of envelopes or a
`.intoto.jsonl` bundle.

```bash
dirgha-witness inspect bundle.intoto.jsonl [--keys trusted.json] [--key HEX ...] [--json]
```

- `--keys` accepts a JSON object mapping keyid to pubkey, a JSON array of
  pubkeys, or `{"keys": {...}}`.
- With trusted keys the summary reports `valid` and `valid_signers` per
  envelope; without them `valid` is `null`.

## `dirgha-witness layout`

Sign a layout or link body, or verify a signed in-toto v1.0 layout against link
metadata.

```bash
dirgha-witness layout sign layout.body.json --key <64-hex> [--out FILE] [--json]
dirgha-witness layout verify layout.json --link FILE ... --owner-key HEX ... [--owner-keys FILE] [--sublayout STEP=FILE ...] [--run-inspections --artifacts DIR] [--now UNIX] [--json]
```

- `layout sign` validates the body (`_type: "layout"` or `"link"`) and
  writes signed metadata (`{"signatures", "signed"}`).
- `layout verify` accepts `--link` files that are single metadata objects,
  DSSE envelopes, JSON arrays of either, or JSON Lines bundles.
- `--owner-key` / `--owner-keys` are the layout owner's Ed25519 public keys.
- Inspections run only with `--run-inspections --artifacts DIR`; without them
  a layout that declares inspections is refused.
- Exit 0 when the layout verifies, 1 when it is refused, 2 for usage errors.

## `dirgha-witness run`

Record a signed Link v0.3 attestation for a step.

```bash
dirgha-witness run --step NAME --key <64-hex> [--material PATH ...] [--product PATH ...] [--out FILE] [--json] [--execute] --command CMD [ARGS ...]
```

- `--material` and `--product` accept files or directories (hashed with
  SHA-256; directory entries are keyed by their path).
- `--command` must be the last option; its arguments are recorded verbatim.
- `--execute` runs the command between hashing materials and products and
  refuses when it exits non-zero.
- Without `--out` the DSSE envelope is printed to stdout.

## `dirgha-witness record`

Two-phase link recording.

```bash
dirgha-witness record start --step NAME --key <64-hex> --material PATH ... [--out FILE] [--json]
dirgha-witness record stop --step NAME --key <64-hex> --product PATH ... [--unfinished FILE] [--out FILE] [--json]
```

- `record start` writes a signed unfinished link (default
  `.<step>.<keyid8>.link-unfinished`) with the materials.
- `record stop` verifies the unfinished link's signature with the given key,
  hashes the products and emits the signed Link v0.3 DSSE envelope.

## `dirgha-witness sign`

Add a signature to layout/link metadata, or verify metadata signatures.

```bash
dirgha-witness sign metadata.json --key <64-hex> [--out FILE] [--json]
dirgha-witness sign metadata.json --verify --key <64-hex> ... [--json]
```

- Signing adds one signature per `--key` over the OLPC canonical JSON of
  `signed` (replacing an existing signature with the same keyid) and writes
  in place unless `--out` is given.
- `--verify` checks that every given public key has a valid signature; exit 0
  when all verify, 1 otherwise.

## `dirgha-witness trust`

Verify trust roots offline.

```bash
dirgha-witness trust tuf --root root.json [--trusted-root OLD.json] [--targets targets.json] [--snapshot snapshot.json] [--timestamp timestamp.json] [--raw-targets FILE] [--raw-snapshot FILE] [--target-file NAME=PATH ...] [--trusted-version ROLE=N ...] [--now UNIX] [--json]
dirgha-witness trust sigstore DOCUMENT --trusted-root trusted_root.json [--identity SAN] [--issuer URI] [--now UNIX] [--json]
```

- `trust tuf` verifies a TUF v1.0 metadata chain: root self-signature
  threshold and expiry, rotation from `--trusted-root` (old and new root
  roles), timestamp -> snapshot -> targets consistency, optional raw-byte
  length/hash checks, target file hashes and rollback floors.
- `trust sigstore` verifies a Sigstore bundle or a PEP 740 provenance
  document: DSSE signature, Fulcio chain to the trusted root, Rekor SET,
  inclusion proof and checkpoint, optional `--identity` and `--issuer`.
- Exit 0 when verified, 1 when refused, 2 for usage errors.

## `dirgha-witness conformance`

Run the IR v0 suite (16 vectors) and the in-toto attestation suite (47 vectors).

```bash
dirgha-witness conformance [--vectors DIR] [--attestation-vectors DIR] [--json]
```

Exit 0 when both suites pass, 1 on any mismatch, 2 on a missing or empty
vectors directory.

## `dirgha-witness version`

```bash
dirgha-witness version [--json]
```

Prints `dirgha-witness 0.1.0` or `{"name": "dirgha-witness", "version": "0.1.0"}`.

## Other entry points

- `python3 hetu-subnet/dirgha-witness <verb>` — the same CLI from a clone.
- `cd hetu-subnet && python3 -m monitor.cli monitor --log path/to/log --once` —
  the checkpoint monitor (see [`docs/monitor.md`](monitor.md)).
- `python3 verifier/verify_witness.py verify --witness w.signed.json --json` —
  the witness verifier (exit 0 ALLOW, 1 REFUSE, 3 ESCALATE, 2 usage).
- `python3 conformance/run.py --vectors conformance/vectors` — IR v0 suite.
- `python3 conformance/run_attestations.py --vectors conformance/attestation_vectors` —
  attestation suite.
