# Settlement State Machine

`ledger/settlement.py` implements a deterministic, offline settlement state
machine over a single persisted job document. Every transition is a pure
function of the job, an explicit integer timestamp `at` (no wall clock is
read), and a command carrying an actor identity, role, payload and
idempotency key. The module depends only on the standard library and the
verifier's RFC 8785 canonicaliser and BLAKE3 helper.

## States

```
created ──fund──▶ funded ──deliver──▶ delivered ──settle──▶ settled
   │                │                    │
   │ cancel         │ expire / refund    ├─dispute─▶ disputed ─resolve─▶ resolved
   ▼                ▼                    │              │
cancelled        expired ◀───────────────┘              │
                    │                                   │
                    └──────refund──────▶ refunded ◀─────┘ (expire / refund)
```

`settled`, `resolved`, `refunded` and `cancelled` are terminal. `expired` is
terminal when no funds were ever escrowed; when escrow is still held it can
only move to `refunded`.

## Transition table

| From | Action | To | Authorized role(s) | Guard |
|---|---|---|---|---|
| `created` | `fund` | `funded` | client (job's client id) | `at < expires_at` |
| `created` | `cancel` | `cancelled` | client (job's client id) | `at < expires_at` |
| `created` | `expire` | `expired` | any actor | `at >= expires_at` |
| `funded` | `deliver` | `delivered` | provider (job's provider id) | `at < expires_at` |
| `funded` | `expire` | `expired` | any actor | `at >= expires_at` |
| `funded` | `refund` | `refunded` | any actor | `at >= expires_at` |
| `delivered` | `settle` | `settled` | evaluator (job's evaluator id) | `at < expires_at` and `at >= delivered_at + dispute_window_secs` |
| `delivered` | `dispute` | `disputed` | client or evaluator (matching id) | `at < expires_at` and `at < delivered_at + dispute_window_secs` |
| `delivered` | `expire` | `expired` | any actor | `at >= expires_at` |
| `delivered` | `refund` | `refunded` | any actor | `at >= expires_at` |
| `disputed` | `resolve` | `resolved` | evaluator (job's evaluator id) | `at < expires_at` |
| `disputed` | `expire` | `expired` | any actor | `at >= expires_at` |
| `disputed` | `refund` | `refunded` | any actor | `at >= expires_at` |
| `expired` | `refund` | `refunded` | any actor | `at >= expires_at` and escrow > 0 |

Roles are `client`, `provider`, `evaluator` and `observer`. For role-bound
actions the actor's `id` must equal the job's designated id for that role;
claiming a role is not enough. `expire` and `refund` are permissionless:
any valid actor identity and role is accepted, which is what makes the
expiry refund unblockable.

The dispute window is half-open: a dispute is accepted while
`at < delivered_at + dispute_window_secs`, and `settle` becomes available at
`delivered_at + dispute_window_secs`. Both remain bounded by `expires_at`.

## Expiry refund property

At or after `expires_at`:

* every ordinary action (`fund`, `cancel`, `deliver`, `settle`, `dispute`,
  `resolve`) fails its time guard, so no counterparty can move the job to a
  terminal outcome or withhold an evaluation to strand funds;
* from every escrowed state (`funded`, `delivered`, `disputed`, `expired`)
  any actor can call `refund` directly and receive state `refunded` with
  escrow zero;
* any actor can call `expire` first, which preserves the escrow and still
  leaves `refund` available;
* an unfunded `created` job can be expired by any actor but has no escrow to
  refund (`GUARD_FAILED`).

The test suite asserts this over the full actor/time/state matrix and over
seeded random command sequences.

## Idempotency and replay

Every command requires a non-empty `idempotency_key`. The key is bound to a
BLAKE3 fingerprint of `{job_id, action, actor, payload}`; `at` is excluded so
a retry with a later clock still matches.

* Same key and same fingerprint: returns the original receipt with
  `replayed: true`; the job and receipt chain are unchanged, even after later
  transitions or terminal finality.
* Same key and a different fingerprint: refused with
  `IDEMPOTENCY_CONFLICT`.
* A new key for an already-applied transition (for example a second
  `settle`): refused with `INVALID_TRANSITION`.
* Terminal states accept no action, so double settlement or double refund is
  impossible.

## Audit receipts and persistence

Each successful transition appends one receipt to `job.receipts`:

```json
{
  "schema": "hetu-settlement-receipt/1",
  "job_id": "job-1",
  "seq": 0,
  "action": "fund",
  "actor": {"id": "client-1", "role": "client"},
  "from_state": "created",
  "to_state": "funded",
  "at": 110,
  "idempotency_key": "fund-1",
  "payload": {},
  "escrow_before": 0,
  "escrow_after": 10000,
  "prev_receipt_digest": null,
  "receipt_digest": "<blake3 over the canonical receipt body>"
}
```

`verify_job` re-derives every `receipt_digest` and the
`prev_receipt_digest` chain, replays each receipt against the transition
table, role authorization, guards and payload rules, and checks the final
state, escrow, timestamps, resolution and idempotency table. Editing any
receipt, the state or the escrow is refused with `CORRUPT_STORE`.

`SettlementStore` persists one job per canonical JSON file with an atomic
write (temporary file in the same directory, `fsync`, `os.replace`).
`step(job, command)` is also available as a pure function for callers that
manage their own storage.

## Payload rules

* `deliver` requires `deliverable_digest`: 64 lowercase hex digits.
* `settle` requires `attestation_digest`: 64 lowercase hex digits.
* `dispute` requires a non-empty `reason`; optional `evidence_digest` must be
  64 lowercase hex digits.
* `resolve` requires `attestation_digest` (64 lowercase hex) and `outcome`
  in `{"provider", "client"}`.
* All payloads must be canonical JSON objects (no floats, no non-string
  keys).

## CLI

Run from `hetu-subnet/`:

```bash
python3 ledger/settlement.py create \
  --file /tmp/job.json --job-id job-1 \
  --client client-1 --provider provider-1 --evaluator evaluator-1 \
  --amount 10000 --expires-at 1000 --dispute-window 50 --at 100

python3 ledger/settlement.py apply \
  --file /tmp/job.json --action fund \
  --actor-id client-1 --role client \
  --idempotency-key fund-1 --at 110

python3 ledger/settlement.py apply \
  --file /tmp/job.json --action deliver \
  --actor-id provider-1 --role provider \
  --idempotency-key deliver-1 --at 200 \
  --payload '{"deliverable_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'

# Permissionless expiry refund by any observer at or after expires_at:
python3 ledger/settlement.py apply \
  --file /tmp/job.json --action refund \
  --actor-id anyone --role observer \
  --idempotency-key refund-1 --at 1000

python3 ledger/settlement.py show --file /tmp/job.json
python3 ledger/settlement.py verify --file /tmp/job.json
```

Exit codes: `0` success, `2` unusable input (file or JSON), `3` refused
(invalid job, authorization, guard, payload, idempotency, or corrupt store).

## Error codes

`INVALID_JOB`, `JOB_EXISTS`, `JOB_NOT_FOUND`, `INVALID_COMMAND`,
`INVALID_PAYLOAD`, `IDEMPOTENCY_CONFLICT`, `INVALID_TRANSITION`,
`UNAUTHORIZED`, `GUARD_FAILED`, `CORRUPT_STORE`.

## Tests

```bash
cd hetu-subnet
python3 -m unittest tests.test_settlement -v
```

The suite covers the full valid/invalid `(state, action)` matrix, the
role/actor authorization matrix, guard boundaries, payload validation,
terminal-state immutability, idempotent replay and conflict detection,
double-settle rejection, the expiry-refund property over every escrowed
state/actor/time plus seeded random sequences, receipt-chain tamper
detection, atomic persistence, and the CLI.
