# Checkpoint signing + threshold witness policy (H3)

Offline, fail-closed checkpoints over signed epoch heads. A checkpoint is
published only when a threshold of distinct witnesses from the policy era
active at that epoch cosign it. No network or chain access is involved.

Code: `hetu-subnet/ledger/checkpoint.py`; tests:
`hetu-subnet/tests/test_checkpoint.py`; exports in `hetu-subnet/ledger/__init__.py`.

## Checkpoint

```json
{
  "schema": "hetu-checkpoint/1",
  "netuid": 12,
  "epoch": 7,
  "tree_size": 1,
  "root_hex": "<32-byte lowercase hex>",
  "prev_head_digest": null,
  "verdicts_digest": "<32-byte lowercase hex>",
  "issued_at": 1700000007,
  "head_digest": "<BLAKE3 of canonical head body>",
  "signer": "<Ed25519 log public key hex>",
  "signature": {
    "alg": "ed25519",
    "hash": "blake3",
    "pubkey": "<same as signer>",
    "sig": "<64-byte lowercase hex>",
    "checkpoint_digest": "<32-byte lowercase hex>"
  },
  "witnesses": [
    {"alg": "ed25519", "pubkey": "<witness hex>", "sig": "<64-byte lowercase hex>"}
  ]
}
```

- Body = every member except `signature` and `witnesses`.
- `checkpoint_digest = BLAKE3-256(RFC 8785 canonical(body))`.
- Origin signature: Ed25519 over the 32 digest bytes by the head signer.
  `sign_checkpoint` first verifies the head's own signature and refuses a key
  that does not match `head.signer`.
- Witness cosignature: Ed25519 over
  `b"hetu-checkpoint-witness/1\n" || digest_bytes` (domain-separated, so a
  cosignature cannot be replayed as an origin signature).
- `verify_checkpoint(checkpoint, policy, head=..., head_key=...)` re-derives
  the digest, verifies the origin signature (and optional pinned signer),
  binds every body field to `head` plus the head signature when a head is
  supplied, selects the active policy era, rejects unknown witnesses,
  rejects duplicate witness entries, verifies every cosignature, and requires
  at least `threshold` distinct witnesses.
- `publish_checkpoint` is the publish gate: it returns a copy only after
  `verify_checkpoint` succeeds.

## Witness policy and rotation

```json
{
  "schema": "hetu-witness-policy/1",
  "eras": [
    {"from_epoch": 0, "threshold": 2, "witnesses": ["<hex>", "<hex>", "<hex>"]},
    {
      "from_epoch": 10,
      "threshold": 2,
      "witnesses": ["<hex>", "<hex>"],
      "previous_policy_digest": "<era 0 digest>",
      "rotation_signatures": [{"pubkey": "<old witness>", "sig": "<hex>"}]
    }
  ]
}
```

- The first era starts at epoch 0 and has no rotation fields.
- `era_digest` hashes the canonical era body
  `{from_epoch, threshold, sorted(witnesses), previous_policy_digest}`.
- Each later era must start strictly after the previous era, carry the exact
  previous era digest, and include at least the previous era's threshold of
  distinct valid rotation signatures from previous-era witnesses over
  `b"hetu-witness-policy-rotation/1\n" || era_digest_bytes`.
- `rotate_policy(...)` appends an era using supplied previous-era private keys
  and refuses insufficient quorum, duplicate/unknown signers, or bad config.
- `active_era(policy, epoch)` picks the latest era with
  `from_epoch <= epoch`. Checkpoints for an epoch are verified only against
  that era's witnesses and threshold.

## CLI (offline)

```bash
# sign a checkpoint over a signed epoch head
python3 ledger/checkpoint.py sign --head head.json --key log.key --out checkpoint.json

# add witness cosignatures
python3 ledger/checkpoint.py cosign --checkpoint checkpoint.json --key w1.key --out checkpoint.json

# verify offline (exit 0 verified, 3 refused, 2 unreadable input)
python3 ledger/checkpoint.py verify \
  --checkpoint checkpoint.json --policy witness-policy.json \
  --head head.json --head-key <64-hex>

# publish gate: emits the checkpoint only if the quorum is satisfied
python3 ledger/checkpoint.py publish \
  --checkpoint checkpoint.json --policy witness-policy.json --out published.json

# rotate the witness set with previous-era quorum signatures
python3 ledger/checkpoint.py rotate-policy \
  --policy witness-policy.json --threshold 2 \
  --witnesses <new-hex> <new-hex> --from-epoch 10 \
  --keys w1.key w2.key --out witness-policy-v2.json

# validate policy and print its digest
python3 ledger/checkpoint.py policy-digest --policy witness-policy.json
```

## Tests

```bash
cd hetu-subnet
python3 -m unittest tests.test_checkpoint -v
```

Covers deterministic vectors (fixed keys, pinned digests and signatures),
forged/tampered checkpoints, wrong-key signers, head binding and signer pin,
valid quorum, insufficient quorum, duplicate witnesses not counted/rejected,
unknown witnesses, forged witness signatures, domain separation, policy
rotation and its refusal cases, the publish gate, and the offline CLI.
