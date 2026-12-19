# External anchoring (H5)

Hetu's on-chain anchor is one external anchor target. The external anchoring
slice in `hetu-subnet/ledger/external.py` adds a second, transport-agnostic
path: a signed epoch head's 76-byte `H1` anchor payload is hashed with
BLAKE3-256, submitted to a public timestamp calendar or transparency log, and
verified offline from the returned proof.

No network client is shipped and no new runtime dependency is introduced. All
backend I/O goes through an injected `AnchorTransport`; tests replay recorded
offline request/response fixtures through `ReplayTransport`.

## Anchor hash

```python
from ledger.external import anchor_hash_for_head

digest = anchor_hash_for_head(head)  # BLAKE3-256 over anchor_payload_bytes(head)
```

The external anchor value is always a 32-byte lowercase hex digest. Passing
`--head <signed-head.json>` to the CLI computes the same value; passing
`--anchor-hash <hex>` anchors an already-computed digest.

## Pluggable adapter interface

Every adapter implements:

- `submit(anchor_hash) -> ticket` — returns a pending ticket object.
- `check(ticket) -> proof` — returns a complete proof, or raises
  `AnchorPendingError` while the backend is still working, or
  `AnchorRejectedError` when the backend refuses/fails the ticket.

Two adapters are included:

| Scheme | Adapter | Pending ticket | Complete proof |
| --- | --- | --- | --- |
| `timestamp-v1` | `TimestampAnchorAdapter` | `ticket_id`, `calendar`, `submitted_at` | canonical leaf + RFC 6962 inclusion path + 80-byte block commitment header and double-SHA256 `block_hash` |
| `transparency-log-v1` | `TransparencyLogAnchorAdapter` | `ticket_id`, `log_id`, `submitted_at` | canonical entry + RFC 6962 inclusion path + Ed25519-signed checkpoint |

Transport contract:

```python
class AnchorTransport(Protocol):
    def request(self, method: str, url: str,
                body: Mapping[str, Any] | None = None) -> Mapping[str, Any]: ...
```

`ReplayTransport.from_file(path)` loads a recorded transcript
(`{"exchanges": [{"method", "url", "request"?, "response"}, ...]}`). It
matches method, URL and (when recorded) canonical request body, consumes each
exchange once, and raises `AnchorTransportError` on any unmatched call — it
never falls back to the network. See
`hetu-subnet/tests/fixtures/anchoring/`.

### `timestamp-v1` proof binding

The leaf preimage is RFC 8785 canonical JSON of:

```json
{"anchor_hash": "...", "calendar": "...", "submitted_at": 0, "ticket_id": "..."}
```

and is included at `leaf_index` in a `batch_size`-leaf RFC 6962 tree under
`merkle_root`. The 80-byte `block_header` layout is:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | block height, unsigned big-endian u64 |
| 8 | 32 | Merkle root, raw bytes |
| 40 | 40 | opaque nonce |

`block_hash = SHA256(SHA256(block_header))`. Verification recomputes the leaf,
checks inclusion, checks header height/root against the proof fields and
recomputes `block_hash`.

### `transparency-log-v1` proof binding

The canonical entry binds `anchor_hash`, `log_id`, `ticket_id`,
`submitted_at` and `integrated_at`; the verifier requires exact equality with
the proof fields and checks RFC 6962 inclusion at `log_index` in `tree_size`
under `root_hash`. The checkpoint body (`origin`, `tree_size`, `root_hash`,
`issued_at`) must match the proof and carries an Ed25519 signature over the
BLAKE3 digest of its canonical body. `log_pubkey` or
`trusted_log_keys[log_id]` optionally pins the log signer; a mismatched pin
fails closed.

## Independent verification

```python
from ledger.external import verify_external_proof

verify_external_proof(proof, anchor_hash)                         # raises on failure
verify_external_proof(proof, anchor_hash, log_pubkey=pubkey_hex)  # pinned log key
```

`verify_external_proof` dispatches on `proof["scheme"]` and performs all
recomputation locally — it takes no adapter and no transport. Absence (`None`,
`{}`), unknown schemes, a different `anchor_hash`, missing fields, tampered
Merkle paths/roots, tampered header/hash, tampered entry/checkpoint fields or
a bad checkpoint signature all raise `AnchorVerificationError`.

## Lifecycle store

`AnchorLifecycleStore(path, max_attempts=5, clock=None)` persists one JSON
store atomically after every change (`schema: hetu-external-anchors/1`).

States:

```
pending --submit ok--> submitted --verified proof--> complete
   |                       |
   +--retry exhausted------+--> failed
```

- `pending`: record created, backend submit not yet accepted (retryable).
- `submitted`: pending ticket stored, awaiting a complete proof.
- `complete`: proof independently verified and stored.
- `failed`: terminal backend refusal, proof refusal, or exhausted retry budget.

Each record stores `created_at`, `updated_at`, `submitted_at`,
`completed_at`, `failed_at`, `attempts`, `max_attempts`, `last_error`,
`ticket`, `proof` and a timestamped `transitions` history. The record id is
deterministic from `(scheme, anchor_hash)`, so duplicate `submit` calls return
the existing record without calling the adapter again (idempotent across
process restarts). `poll(record_id, adapter)` retries a pending submit or
checks a submitted ticket; each adapter call consumes one attempt, and
`pending`/transport errors mark the record `failed` once the budget is
exhausted. A returned proof is persisted only after `verify_external_proof`
accepts it; absence/tamper marks the record `failed` immediately.

## CLI (offline fixtures)

From `hetu-subnet/`:

```bash
python3 ledger/external.py submit \
  --store /tmp/anchors.json --scheme timestamp-v1 \
  --endpoint https://calendar.fixture.invalid \
  --fixture tests/fixtures/anchoring/timestamp_transcript.json \
  --anchor-hash abababababababababababababababababababababababababababababababab

python3 ledger/external.py poll \
  --store /tmp/anchors.json --record-id <id> \
  --endpoint https://calendar.fixture.invalid \
  --fixture tests/fixtures/anchoring/timestamp_transcript.json

# second poll against timestamp_check_complete.json reaches complete
python3 ledger/external.py poll \
  --store /tmp/anchors.json --record-id <id> \
  --endpoint https://calendar.fixture.invalid \
  --fixture tests/fixtures/anchoring/timestamp_check_complete.json

python3 ledger/external.py verify \
  --proof /tmp/proof.json \
  --anchor-hash abababababababababababababababababababababababababababababababab

python3 ledger/external.py list --store /tmp/anchors.json
```

Exit codes: `0` success, `2` usage/unreadable input, `3` record failed or
anchor refused. For `transparency-log-v1`, pass `--log-pubkey <hex>` on
`poll`/`verify` to pin the log signer.

## Tests

```bash
cd hetu-subnet
python3 -m unittest tests.test_external_anchor -v
```

Covers independent verification of both proof schemes, tamper/absence/hash
mismatch fail-closed cases, adapter submit/pending/complete flow, persisted
`pending -> submitted -> complete` transitions with timestamps, bounded
retries to `failed`, duplicate-submit idempotency across reload, and the CLI
entrypoint.

## What remains of H5

- No live HTTP transport is shipped; real calendar/log submission still needs
  an operator-supplied transport (and network egress policy).
- `timestamp-v1` verifies the compact header hash commitment and inclusion
  path offline, but does not validate chain proof-of-work/difficulty or a
  chain of headers; `transparency-log-v1` signature verification is only as
  trustworthy as the pinned log key (or the embedded key when unpinned).
- The lifecycle store is a single-writer JSON file (atomic replace, no
  multi-process lock) and polling is explicit via `poll`; no background
  scheduler is included.
