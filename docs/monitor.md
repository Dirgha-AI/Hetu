# Monitor, auditor and split-view detection (HET-08)

The monitor watches the public epoch log from the outside. It never
writes to the log and never trusts a single source: it audits each
mirror's signed heads against the invariants a transparency log must
keep, compares mirrors against each other to detect equivocation, and
records every result in an append-only log of its own.

Code: `hetu-subnet/monitor/` (`view.py`, `auditor.py`, `splitview.py`,
`daemon.py`); tests: `hetu-subnet/tests/test_monitor.py`.

```
transport(source) -> View ──┬─▶ auditor.audit_view(view)  ── findings, consistency checks
                            └─▶ splitview.detect_split_view(views) ── agreement or split evidence
                                        │
                                        ▼
                             daemon.Monitor.check_once()
                                        │
                                        ▼
                        append-only JSONL record (seq, prev digest, digest)
```

## Views

A `View` is one source's snapshot of the log: the signed epoch heads it
serves, the verdict array each head commits to (when published), and any
witness cosignatures. `View.from_directory` reads the same layout the
transparency page uses (`<epoch>.head.json` + `<epoch>.verdicts.json`,
optionally under `heads/`). The daemon's directory transport is offline;
tests inject in-memory views.

## Auditor invariants

`audit_view(view, expected_signer=..., now=..., max_age=...)` returns an
`AuditReport` whose state is the worst severity found. It never raises on
a bad log.

| Invariant | Check | Finding (severity) |
|---|---|---|
| Signature validity | every head verifies under its own signer | `SIGNATURE_INVALID`, `SIGNATURE_MALFORMED` (degraded) |
| Signer pin | `head.signer` equals the pinned head key | `SIGNER_MISMATCH` (degraded) |
| Append-only | epoch advances by one; `prev_head_digest` names the previous signed head | `CHAIN_GAP` (degraded), `CHAIN_REWRITTEN` (split) |
| Append-only | tree size never shrinks | `TREE_SIZE_SHRANK` (split) |
| Checkpoint monotonicity | same tree size implies same signed root; issued_at never regresses | `SAME_SIZE_DIFFERENT_ROOT` (split), `ISSUED_AT_REGRESSION` (degraded) |
| No double issuance | one epoch, two different signed heads | `DUPLICATE_EPOCH` (split) |
| Consistency | RFC 6962 consistency proof re-derived from the newer epoch's published leaves and verified against both signed roots | `INCONSISTENT_HISTORY` (split), `CONSISTENCY_UNCHECKED` (degraded) |
| Head-to-epoch binding | `tree_size`, `root_hex` and `verdicts_digest` match the published verdicts | `BINDING_SIZE` (degraded), `BINDING_ROOT`, `BINDING_VERDICTS_DIGEST` (split) |
| Inclusion | spot inclusion proofs re-derive the signed root | `INCLUSION_FAILED` (split) |
| Issuance timing | newest head not from the future and not older than `max_age` | `FUTURE_ISSUED_AT`, `STALE_CHECKPOINT` (degraded) |
| Signer coherence | one log operated under one key per run | `SIGNER_MIX` (degraded) |

The binding row is the log-level form of manifest binding: a head signs
the digest of the exact verdict array it adjudicated, and each head signs
its predecessor's digest, so a verdict cannot be swapped under an
unchanged head, and a head cannot be swapped under an unchanged successor.

## Split-view detection

`detect_split_view(views, expected_signer=..., witness_keys=..., min_cosignatures=...)`
compares the latest head of every view pairwise:

| Situation | Result |
|---|---|
| identical head digest | agreement |
| same epoch, different tree size | `SAME_EPOCH_DIFFERENT_SIZE` (split) |
| same tree size, different root | `SAME_SIZE_DIFFERENT_ROOT` (split) |
| same epoch/size/root, different head body | `SAME_EPOCH_DIFFERENT_HEAD` (split) |
| different sizes, consistency proof verifies | agreement (append-only) |
| different sizes, consistency proof fails | `INCONSISTENT_HISTORY` (split) |
| different sizes, no verdicts to prove from | `CONSISTENCY_UNCHECKED` (degraded) |
| fewer than two trustworthy mirrors | `INSUFFICIENT_MIRRORS` (degraded) |

A split finding carries evidence: both signed heads (with their digests,
epochs, sizes, roots and raw bodies), the failed consistency proof
elements, or two inclusion proofs for the first leaf the mirrors disagree
on -- each proof verified against its own signed root, so the evidence is
self-contained.

A genuine "no split" result is reported honestly: `split: false` plus the
agreed head digest, epoch, size and root. Agreement is only `ok` when the
configured witness quorum is met; otherwise it is `degraded`, never
silently "no split".

### Witness cosignatures

Cosignatures use the checkpoint witness scheme, so a cosignature over a
head digest is portable across both layers:

```json
{
  "alg": "ed25519",
  "pubkey": "<32-byte witness public key hex>",
  "head_digest": "<BLAKE3 of the canonical head body>",
  "tree_size": 6,
  "sig": "<Ed25519 over b\"hetu-checkpoint-witness/1\\n\" + digest bytes>"
}
```

`verify_cosignature` raises `SplitViewError` for a malformed record and
returns `False` for a bad signature, wrong head or wrong witness.
`sign_cosignature(head, private_key_hex)` is the witness-side helper.

## Monitor loop

`Monitor(sources, transport, log, clock=..., sleep=..., interval=...)`
runs one check per cycle:

1. fetch every source (`transport`); a failure becomes a
   `SOURCE_UNAVAILABLE` finding and the cycle continues;
2. audit every view (`audit_view`) and compare them (`detect_split_view`);
3. compute the worst state and append one record to the monitor log.

`clock`, `sleep` and `transport` are injected, so the loop is tested
deterministically with no network and a fake clock. `run(cycles=N)`
performs `N` checks and sleeps `interval` seconds between them
(`cycles=None` runs until interrupted).

### Monitor log

JSON Lines, one record per check, append-only and digest-chained:

```json
{
  "schema": "hetu-monitor/1",
  "seq": 0,
  "prev_record_digest": null,
  "observed_at": 1700000000,
  "state": "ok",
  "exit_code": 0,
  "findings": [],
  "audits": [{"view": "a", "state": "ok", "consistency": [{"from_epoch": 7, "to_epoch": 8, "ok": true}]}],
  "split": {"split": false, "agreed_head_digest": "<hex>", "witnesses": []},
  "record_digest": "<BLAKE3 of the RFC 8785 canonical record without this field>"
}
```

`MonitorLog.read()` re-derives every digest and the `prev_record_digest`
chain; editing, reordering or deleting a record raises `MonitorLogError`.
One writer is assumed. Truncating the tail is only detectable against an
externally kept tip digest, which is out of scope here.

States and exit codes:

| State | Meaning | Exit |
|---|---|---|
| `ok` | all views audited clean and mirrors agree (quorum met) | 0 |
| `degraded` | a check could not be completed: bad signature, stale head, missing proofs, transport failure, unmet quorum | 2 |
| `split` | two signed heads contradict each other: fork, rewrite or mirror equivocation | 3 |

## Command line

```bash
# One-shot audit of a published log directory (offline)
python3 -m monitor.auditor --dir path/to/log --head-key <ed25519-pubkey-hex> --now 1700000000

# Monitor two mirrors once, writing the append-only result log
python3 -m monitor.daemon \
  --source a=path/to/mirror-a --source b=path/to/mirror-b \
  --log monitor.jsonl --head-key <hex> --witness-key <hex> --min-cosignatures 1 --now 1700000000

# Continuous monitoring every 60 s (Ctrl-C to stop)
python3 -m monitor.daemon --source a=mirror-a --source b=mirror-b --log monitor.jsonl --cycles 0 --interval 60
```

Both commands exit with the worst state observed (0/2/3).

## What this does not prove

- One source cannot detect a split; it reports `INSUFFICIENT_MIRRORS`.
- Consistency needs the newer epoch's verdicts; a log that publishes only
  heads is audited as `degraded`, not trusted.
- Without a pinned `--head-key`, the auditor verifies heads against their
  own embedded signer (trust-on-first-use) and says so in
  `signer_source`; production should pin.
- The monitor log detects edits and deletions inside the log, not a
  truncated tail.

## `dirgha-witness monitor` CLI (exit 0/1/2)

`monitor.cli` is the operator-facing verb; run it from `hetu-subnet/` as `python3 -m monitor.cli monitor` (argparse program name `dirgha-witness monitor`). It watches one log's signed
checkpoints, compares extra mirrors when given, and remembers the last tip
in a small local state file so equivocation that spans two runs is still
caught.

```sh
# One check, human-readable
python3 -m monitor.cli monitor --log path/to/log --once --now 1700000000

# One check with a pinned signer and JSON on stdout
python3 -m monitor.cli monitor --log log --once --json --head-key <hex>

# Two mirrors, every 60 s, state persisted between runs
python3 -m monitor.cli monitor --log a=log-a --mirror b=log-b \
  --state state.json --interval 60
```

Flags: `--log PATH` (required), `--mirror [NAME=]PATH` (repeatable),
`--state PATH` (default `./dirgha-witness-monitor-state.json`), `--once` or
`--interval SECONDS` (mutually exclusive), `--cycles N` for a bounded loop,
`--json`, `--head-key`, `--witness-key`, `--min-cosignatures`, `--max-age`,
`--now`.

### Exit contract

| code | meaning |
| ---- | ------- |
| 0 | clean: every invariant held and the tip advanced monotonically |
| 1 | integrity finding: split view, equivocation, rollback, or a log that could not be fully checked (fail closed) |
| 2 | operational error: unreadable log, corrupt or mismatched state, bad arguments, unwritable state |

`--json` prints exactly one report object per check:
`schema`, `log`, `state_file`, `observed_at`, `state`, `exit_code`,
`findings`, `audits`, `split`.

### Persisted state

`monitor.state` stores `<mirror> -> {epoch, tree_size, root_hex,
head_digest, observed_at}` plus the first root seen at every tree size.
A state file that is unreadable, malformed, has the wrong schema, or
belongs to another log is rejected with exit 2 rather than overwritten.
Writes are atomic. The first root at a size wins, so a signed fork stays
reported on later runs; delete the state file only to accept a deliberate
re-genesis.

State checks: `ROLLBACK` (tree size decreased), `SPLIT_SAME_SIZE` (a
different root for a size already observed, on any mirror), and
`EPOCH_ROLLBACK` (newest epoch went backwards).
