# Receipt ingestion (H4)

`hetu-subnet/ledger/receipts.py` is the offline receipt-ingestion pipeline:
parse a signed receipt envelope, verify its Ed25519 signature, resolve the
signer in a revocable/expiring trust store, reject malformed, replayed and
conflicting receipts with named reasons, and apply duplicates idempotently.

Everything is deterministic: time is always an explicit integer `now` and the
signed bytes are RFC 8785 canonical JSON over BLAKE3-256, matching the rest of
the settlement layer. No network or chain call is made.

## Receipt envelope

```json
{
  "schema": "hetu-receipt/1",
  "receipt_id": "urn:uuid:1f0e2a34-5b6c-4d7e-8f90-abcdefabcdef",
  "issuer": "<64 lowercase hex Ed25519 public key>",
  "issued_at": 1700000000,
  "body": { "decision": "REFUSE", "score_ppm": 0 },
  "signature": {
    "alg": "ed25519",
    "canonicalisation": "RFC8785",
    "hash": "blake3",
    "pubkey": "<must equal issuer>",
    "sig": "<128 lowercase hex>",
    "receipt_digest": "<64 lowercase hex BLAKE3>"
  }
}
```

- `receipt_id` is a non-empty string (at most 256 characters, no whitespace or
  control characters) and is the idempotency key.
- `body` must be a JSON object; floats and non-string keys are refused.
- `receipt_digest` is BLAKE3-256 over the RFC 8785 canonical envelope with
  `signature` removed. The Ed25519 signature is over those digest bytes.
- `signature.pubkey` must equal `issuer`; the scheme fields are fixed.
- Unknown envelope/signature members are refused (fail-closed).

Signing helper: `ledger.receipts.sign_receipt(unsigned_receipt, private_key_hex)`.

## Trust store

Operator-held JSON (`hetu-key-trust/1`); `schema` is optional, `keys` is
required:

```json
{
  "schema": "hetu-key-trust/1",
  "keys": [
    {
      "pubkey": "<64 lowercase hex>",
      "label": "active-a",
      "not_before": 1699990000,
      "expires_at": 1700005000,
      "revoked": false,
      "revoked_at": null
    }
  ]
}
```

- `not_before` defaults to `0`; `expires_at` is `null` or an integer greater
  than `not_before`; `revoked` defaults to `false`; `revoked_at` is `null` or
  an integer timestamp.
- At evaluation time `now`, a key is revoked if `revoked` is true or
  `revoked_at <= now`; it is not yet valid if `now < not_before`; it is
  expired if `expires_at <= now`.
- Duplicate pubkeys, unknown fields and malformed timestamps are refused.

## Ingestion semantics

`ReceiptStore.ingest(receipt, trust, *, now, max_age_s=None, max_skew_s=0)`
runs this order:

1. Validate arguments and load the trust store structure.
2. Parse and structurally validate the envelope (`malformed`).
3. Verify the digest and Ed25519 signature (`bad_signature`).
4. Look up `receipt_id` in the application log:
   - same content digest: return the prior result as an idempotent duplicate
     (`status: "duplicate"`, `applied: false`, same `sequence`/`result`, store
     untouched);
   - different content digest: reject as `conflict` (replay with altered
     content; store untouched).
5. Enforce the freshness window: `issued_at < now - max_age_s` or
   `issued_at > now + max_skew_s` is rejected as `replay`.
6. Resolve the signer key in the trust store (`unknown_key`, `key_revoked`,
   `key_not_yet_valid`, `key_expired`).
7. Apply once: assign the next monotonic `sequence`, record the result and
   increment `next_sequence`.

Every rejection is a `ReceiptError` with `.reason` in `REASONS`:
`malformed`, `bad_signature`, `unknown_key`, `key_revoked`, `key_expired`,
`key_not_yet_valid`, `replay`, `conflict`.

Duplicate retries return the prior decision even if the key was revoked after
the first application, so an idempotent retry cannot double-apply or lose its
recorded result.

## Application log

`ReceiptStore` persists as `hetu-receipt-store/1`:

```json
{
  "schema": "hetu-receipt-store/1",
  "next_sequence": 2,
  "entries": {
    "<receipt_id>": {
      "receipt_id": "...",
      "content_digest": "...",
      "issuer": "...",
      "issued_at": 1700000000,
      "sequence": 1,
      "applied_at": 1700000200,
      "result": { "...": "deterministic applied result" }
    }
  }
}
```

`save(path)` writes deterministic JSON atomically (temp file + replace).

## Python API

```python
from ledger.receipts import ReceiptStore, load_trust_store

trust = load_trust_store("trust.json")
store = ReceiptStore.load("store.json")  # or ReceiptStore()
result = store.ingest(receipt, trust, now=1700000200, max_age_s=3600)
if result.applied:
    store.save("store.json")
```

Also exported from `ledger`: `parse_receipt`, `validate_receipt`,
`verify_receipt`, `verify_receipt_document`, `receipt_digest`, `sign_receipt`,
`ingest_receipt`, `TrustStore`, `TrustedKey`, `ReceiptStore`, `IngestResult`,
`ReceiptError`, `REASONS`.

## CLI

```bash
PYTHONPATH=hetu-subnet python3 hetu-subnet/ledger/receipts.py ingest \
  --receipt receipt.json --trust trust.json --store store.json \
  --now 1700000200 --max-age 3600

PYTHONPATH=hetu-subnet python3 hetu-subnet/ledger/receipts.py verify \
  --receipt receipt.json --trust trust.json --now 1700000200 --max-age 3600
```

- `ingest` prints the accepted/duplicate JSON result and writes the store only
  when a new receipt is applied.
- `verify` checks signature, freshness and trust without a store.
- Exit codes: `0` accepted or idempotent duplicate, `1` receipt rejected
  (stdout JSON `{"ok": false, "reason": ..., "detail": ...}`), `2` usage or
  unreadable input/store.
- Pass `--now` for deterministic runs; without it the current Unix time is
  used. `--max-age` is optional (omitted means no age bound; future-dated
  receipts beyond `--max-skew` are still rejected as replay).

## Deterministic vectors

`hetu-subnet/tests/fixtures/receipts/vectors-v1.json` holds fixed test-only
Ed25519 keys, a trust store with active/revoked/expired/not-yet-valid keys, a
fixed clock and signed receipts for: valid, duplicate, same-id conflict, bad
signature (tampered body and tampered digest), unknown key, revoked key,
expired key, not-yet-valid key, stale replay, future replay, and malformed
envelopes. Each case carries its expected outcome in `expectations`.

```bash
cd hetu-subnet
PYTHONPATH=/tmp/opencode/blake3lib python3 -m unittest tests.test_receipts -v
```

## Scope and remaining work

This slice covers local receipt ingestion, verification, key revocation and
expiry, idempotency, conflict/replay rejection, a JSON application log and a
CLI. Not included: remote key discovery/rotation feeds, a batch ingestion
endpoint, HTTP/service wiring, and on-chain anchoring of ingested receipts.
